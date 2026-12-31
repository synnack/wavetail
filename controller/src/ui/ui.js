const $ = id => document.getElementById(id);
let floors = [], profiles = [], materials = [], apInputs = [], fleetAps = [], plannedAps = [], plannedGroups = [], areas = [], currentFloor = '0', currentWallProfile = null, lastPlan = null, simData = null, activeSta = null, vlanNames = {};
let selectedWallId = null, probePos = null, probeMode = false, placeApMode = false, selectedAp = null, moveApMode = false, simAnim = null, waveAnim = null;
let locateFix = null; // {mac, floor, x, y, radius_mm} client-position overlay (mm)
let locateBearings = []; // calibrated AP bearing rays for the active locate
let locateFocusFloor = null;
let activeStaBlacklisted = false;
let csrfToken = '', currentUser = null;
const ANTENNA_PROFILES = {
  'ceiling-omni': { gain: 3, elevation: -90, directional: false },
  'omni': { gain: 3, elevation: 0, directional: false },
  'wall-panel': { gain: 6, elevation: 0, directional: true, hpbwH: 90, hpbwV: 60, ftb: 20 },
  'directional': { gain: 8, elevation: 0, directional: true, hpbwH: 45, hpbwV: 45, ftb: 25 },
};

function mk(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') e.className = v;
      else if (k === 'text') e.textContent = v;
      else if (k === 'selected') e.selected = !!v;
      else if (k === 'disabled') e.disabled = !!v;
      else e.setAttribute(k, String(v));
    }
  }
  appendKids(e, kids);
  return e;
}
function svgEl(tag, attrs, ...kids) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'text') e.textContent = v;
      else e.setAttribute(k, String(v));
    }
  }
  appendKids(e, kids);
  return e;
}
function appendKids(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}
function cardNodes(items) {
  return items.map(([label, value]) => mk('div', { class: 'card' },
    mk('div', { class: 'v' }, value), mk('div', { class: 'l' }, label)));
}
function emptyNode(msg) { return mk('div', { class: 'chart-empty' }, msg); }

function status(msg, cls='') { const e=$('status'); e.textContent=msg; e.className=cls; }

// Header badge reflecting whether a candidate (pending) configuration
// exists. Refreshed cheaply on boot and after every mutation flow; only a
// diff emptiness check, not the full diff text.
let pendingBadgeState = null;
async function refreshPendingBadge(force=false) {
  try {
    const r = await api('/v1/ui/config/diff');
    const has = !!(r.diff && r.diff.trim());
    if (has !== pendingBadgeState || force) {
      pendingBadgeState = has;
      const el = $('pending-badge');
      if (el) el.classList.toggle('hidden', !has);
    }
    return has;
  } catch(e) { return pendingBadgeState; }
}
function showLogin(msg='') {
  $('login-screen').classList.remove('hidden');
  $('app-main').classList.add('hidden');
  $('logout-btn').classList.add('hidden');
  $('who').textContent = '';
  $('login-error').textContent = msg;
}
function showApp() {
  $('login-screen').classList.add('hidden');
  $('app-main').classList.remove('hidden');
  $('logout-btn').classList.remove('hidden');
  $('who').textContent = currentUser ? (currentUser.username + ' (' + currentUser.role + ')') : '';
}
async function api(path, opts={}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = {'Content-Type':'application/json', ...(opts.headers||{})};
  if (!['GET','HEAD','OPTIONS'].includes(method) && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const r = await fetch(path, {credentials:'same-origin', ...opts, method, headers});
  const text = await r.text();
  let data = null; try { data = JSON.parse(text); } catch(e) {}
  if (r.status === 401) { showLogin('Please sign in'); throw new Error((data && data.error) || 'login required'); }
  if (!r.ok) throw new Error((data && data.error) || text || ('HTTP '+r.status));
  return data;
}
function persistUiState() {
  try {
    sessionStorage.setItem('wt-ui', JSON.stringify({
      ov: $('ov-range') ? $('ov-range').value : null,
      sta: $('sta-range') ? $('sta-range').value : null,
    }));
  } catch(e) {}
}
function restoreUiState() {
  try {
    const s = JSON.parse(sessionStorage.getItem('wt-ui') || '{}');
    if (s.ov) $('ov-range').value = s.ov;
    if (s.sta) $('sta-range').value = s.sta;
    const m = sessionStorage.getItem('wt-clients-mode');
    if (m === 'active' || m === 'history') clientsMode = m;
  } catch(e) {}
}
async function boot() {
  restoreUiState();
  try {
    const ai = await fetch('/v1/ui/auth-info', {credentials:'same-origin'}).then(r=>r.json()).catch(()=>({oidc:false}));
    if (ai.oidc) $('oidc-link').classList.remove('hidden');
    const me = await api('/v1/ui/me');
    currentUser = {username: me.username, role: me.role};
    csrfToken = me.csrf || '';
    showApp();
    applyRoute();
    refreshPendingBadge(true);
  } catch(e) { showLogin(''); }
}
async function login() {
  const username = $('login-user').value.trim();
  const password = $('login-pass').value;
  $('login-error').textContent = '';
  try {
    const r = await fetch('/v1/ui/login', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body:JSON.stringify({username, password})});
    const d = await r.json().catch(()=>({}));
    if (!r.ok) { $('login-error').textContent = d.error || 'login failed'; return; }
    csrfToken = d.csrf || '';
    currentUser = {username: d.username, role: d.role};
    showApp();
    restoreUiState();
    applyRoute();
  } catch(e) { $('login-error').textContent = e.message; }
}
async function logout() {
  try { await api('/v1/ui/logout', {method:'POST', body:'{}'}); } catch(e) {}
  currentUser = null; csrfToken = '';
  showLogin('Signed out');
}
const TABS = ['overview','clients','discovery','floorplan','rf','ap'];
// Old bookmarks may still point at #/mdns — redirect to #/discovery.
if (location.hash === '#/mdns') location.hash = '#/discovery';
function currentHashFloor() {
  const segs = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  return segs[0] === 'floorplan' && segs[1] ? decodeURIComponent(segs[1]) : null;
}
function showTab(tab) {
  document.querySelectorAll('#nav button').forEach(x=>x.classList.toggle('active', x.dataset.tab===tab));
  TABS.forEach(t => $('tab-'+t).classList.toggle('hidden', t!==tab));
}
// Hash router: #/<tab>, #/clients/<mac>, #/ap/<name>, #/floorplan/<floor> —
// so browser refresh and Back/Forward land on the page (and detail view)
// that was open.
function goto(path) {
  const target = '#' + path;
  if (location.hash === target) applyRoute();
  else location.hash = target;
}
async function applyRoute() {
  const segs = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  const tab = TABS.includes(segs[0]) ? segs[0] : 'overview';
  if (tab === 'ap' && segs[1]) { await renderAp(decodeURIComponent(segs[1])); return; }
  if (tab === 'clients' && segs[1]) {
    // Prime the base list behind the detail so "back" has content.
    initClientsTab();
    await renderSta(decodeURIComponent(segs[1]));
    return;
  }
  if (tab === 'floorplan') {
    const want = currentHashFloor();
    if (want) currentFloor = want; // restored before loadFloorData picks
    else if (locateFocusFloor) { currentFloor = locateFocusFloor; locateFocusFloor = null; }
  }
  showTab(tab);
  if (tab === 'clients') $('sta-detail').classList.add('hidden');
  if (tab === 'overview') loadOverview();
  else if (tab === 'clients') initClientsTab();
  else if (tab === 'discovery') loadMdnsInventory();
  else if (tab === 'floorplan' || tab === 'rf') loadFloorData();
}
window.addEventListener('hashchange', applyRoute);
document.querySelectorAll('#nav button').forEach(b => b.addEventListener('click', () => goto('/' + b.dataset.tab)));

function table(el, headers, rows, onRow, opts={}) {
  if (opts.sortable) {
    if (!el._tableSort) el._tableSort = { col: opts.defaultSort ?? null, dir: 1 };
  }
  let data = rows.slice();
  const st = el._tableSort;
  if (opts.sortable && st && st.col !== null && st.col !== undefined) {
    const col = st.col;
    data.sort((a, b) => {
      let av = a[col] ?? '', bv = b[col] ?? '';
      if (av === '-') av = ''; if (bv === '-') bv = '';
      const an = Number(av), bn = Number(bv);
      let cmp;
      if (av !== '' && bv !== '' && !isNaN(an) && !isNaN(bn)) cmp = an - bn;
      else cmp = String(av).localeCompare(String(bv), 'en', { numeric: true, sensitivity: 'base' });
      if (cmp === 0) cmp = String(a[0] ?? '').localeCompare(String(b[0] ?? ''));
      return cmp * st.dir;
    });
  }
  const thead = mk('thead');
  const htr = mk('tr');
  headers.forEach((h, i) => {
    if (!opts.sortable) {
      htr.appendChild(mk('th', null, h));
    } else {
      const arrow = st && st.col === i ? (st.dir > 0 ? ' ▲' : ' ▼') : '';
      htr.appendChild(mk('th', { class: 'sortable', 'data-col': i }, String(h), mk('span', { class: 'sort-arrow' }, arrow)));
    }
  });
  thead.appendChild(htr);
  const tbody = mk('tbody');
  // Sort the full dataset (so the cap applies to the sorted result), then
  // render only the first maxRows rows — keeps huge fleets DOM-friendly.
  const view = opts.maxRows && data.length > opts.maxRows ? data.slice(0, opts.maxRows) : data;
  view.forEach((r, i) => {
    const tr = mk('tr', { class: onRow ? 'clickable' : '', 'data-i': i });
    r.forEach(c => {
      const td = mk('td');
      if (c instanceof Node) td.appendChild(c); else td.textContent = String(c ?? '');
      tr.appendChild(td);
    });
    if (onRow) tr.addEventListener('click', () => onRow(i, view[i]));
    tbody.appendChild(tr);
  });
  if (view.length !== data.length) {
    tbody.appendChild(mk('tr', { class: 'row-note' },
      mk('td', { colspan: headers.length }, '… first ' + view.length + ' of ' + data.length + ' rows — filter to narrow down')));
  }
  el.replaceChildren(thead, tbody);
  if (opts.sortable) {
    el.querySelectorAll('th.sortable').forEach(th => th.addEventListener('click', () => {
      const col = Number(th.dataset.col);
      if (el._tableSort.col === col) el._tableSort.dir *= -1;
      else { el._tableSort.col = col; el._tableSort.dir = 1; }
      table(el, headers, rows, onRow, opts);
    }));
  }
}

const PALETTE = ['#0b6bcb','#1a7f37','#d98b00','#c62828','#7b61ff','#00897b','#ad1457','#6d4c41','#546e7a','#2e7d32'];

// "6g - Ch 5 @ 80 MHz" — band with channel and width when known; falls back
// to plain band, then '-'. Single formatter for every client table so the
// cells stay consistent.
function fmtDevice(u) {
  const ty = u.device_type || '-';
  const model = u.device_model_name || u.device_model;
  return model ? ty + ' (' + model + ')' : ty;
}

function opClassBand(oc) {
  if (oc >= 81 && oc <= 84) return '2g';
  if (oc >= 131) return '6g';
  return '5g';
}
function fmtBandChan(band, channel, widthMhz) {
  if (!band && channel == null) return '-';
  let s = band || '?';
  if (channel != null) s += ' - Ch ' + channel;
  if (widthMhz != null) s += ' @ ' + widthMhz + ' MHz';
  return s;
}

function fmtVlan(v, names) {
  if (v == null || v === '') return '-';
  const key = String(v);
  if (key === 'none') return key;
  const n = (names || vlanNames || {})[key];
  return n ? n + ' (' + key + ')' : key;
}

const STA_CONNECT_WINDOW_MS = 30000;
const STA_TIMELINE_TARGET_MS = 1000;

function fmtDurMs(ms) {
  ms = Number.isFinite(Number(ms)) ? Number(ms) : 0;
  if (ms < 1000) return ms + 'ms';
  if (ms < 60000) return (ms / 1000).toFixed(2) + 's';
  return Math.floor(ms / 60000) + 'm' + String(Math.floor((ms % 60000) / 1000)).padStart(2, '0') + 's';
}

function fmtAgoMs(now, t) {
  return fmtDurMs(Math.max(0, now - t)) + ' ago';
}

function staNum(v) {
  return (typeof v === 'number' && Number.isFinite(v)) ? v : null;
}

function staOffset(u, key) {
  const assoc = staNum(u && u.assoc_ms);
  const t = staNum(u && u[key]);
  if (assoc == null || t == null || t < assoc) return null;
  return t - assoc;
}

function staJoinOffset(u, key) {
  const o = staOffset(u, key);
  return (o != null && o <= STA_CONNECT_WINDOW_MS) ? o : null;
}

// Same association-relative phases as `wavetail show clients sta`. Late
// observations keep their row and clamp at the right edge of the 1s axis.
function staTimelineEvents(u) {
  if (staNum(u && u.assoc_ms) == null) return null;
  const off = k => staOffset(u, k);
  const events = [{ type: 'point', label: 'assoc', start: 0, end: 0 }];
  const pushPoints = (start, startLabel, end, endLabel) => {
    if (start != null) events.push({ type: 'point', label: startLabel, start, end: start });
    if (end != null) events.push({ type: 'point', label: endLabel, start: end, end });
  };
  const pushSpan = (label, s, e, startLabel, endLabel) => {
    if (s != null && e != null && s <= e) {
      events.push({ type: 'span', label, start: s, end: e });
    } else {
      pushPoints(s, startLabel || label, e, endLabel || label);
    }
  };
  const eapStart = off('eap_start_ms');
  const eapAuth = off('eap_auth_ms');
  pushSpan('eap', eapStart, eapAuth, 'eap start', 'eap auth');
  const auth = off('auth_at_ms');
  const authorized = off('authorized_at_ms');
  pushSpan('auth', auth, authorized, 'auth', 'authorized');
  const dhcp4Start = off('dhcpv4_start_ms');
  const dhcp4Ack = off('dhcpv4_ack_ms');
  const dhcp4Nak = off('dhcpv4_nak_ms');
  const dhcp4End = dhcp4Ack ?? dhcp4Nak;
  if (dhcp4Start != null && dhcp4End != null && dhcp4Start <= dhcp4End) {
    events.push({ type: 'span', label: 'dhcpv4', start: dhcp4Start, end: dhcp4End });
  } else {
    if (dhcp4Start != null) events.push({ type: 'point', label: 'dhcpv4 start', start: dhcp4Start, end: dhcp4Start });
    if (dhcp4End != null) {
      events.push({ type: 'point', label: dhcp4Ack != null ? 'dhcpv4 ack' : 'dhcpv4 nak', start: dhcp4End, end: dhcp4End });
    }
  }
  const offer = off('dhcpv4_offer_ms');
  if (offer != null) events.push({ type: 'point', label: 'dhcpv4 offer', start: offer, end: offer });
  if (dhcp4Nak != null && dhcp4Ack != null) {
    events.push({ type: 'point', label: 'dhcpv4 nak', start: dhcp4Nak, end: dhcp4Nak });
  }
  const dhcp6Start = off('dhcpv6_start_ms');
  const dhcp6Reply = off('dhcpv6_reply_ms');
  const dhcp6Nolease = off('dhcpv6_nolease_ms');
  const dhcp6End = dhcp6Reply ?? dhcp6Nolease;
  if (dhcp6Start != null && dhcp6End != null && dhcp6Start <= dhcp6End) {
    events.push({ type: 'span', label: 'dhcpv6', start: dhcp6Start, end: dhcp6End });
  } else {
    if (dhcp6Start != null) events.push({ type: 'point', label: 'dhcpv6 start', start: dhcp6Start, end: dhcp6Start });
    if (dhcp6End != null) {
      events.push({ type: 'point', label: dhcp6Reply != null ? 'dhcpv6 reply' : 'dhcpv6 no lease', start: dhcp6End, end: dhcp6End });
    }
  }
  const adv = off('dhcpv6_adv_ms');
  if (adv != null) events.push({ type: 'point', label: 'dhcpv6 adv', start: adv, end: adv });
  if (dhcp6Nolease != null && dhcp6Reply != null) {
    events.push({ type: 'point', label: 'dhcpv6 no lease', start: dhcp6Nolease, end: dhcp6Nolease });
  }
  const rs = off('rs_ms');
  const ra = off('ra_ms');
  if (rs != null && ra != null && rs <= ra) {
    events.push({ type: 'span', label: 'rs→ra', start: rs, end: ra });
  } else {
    if (rs != null) events.push({ type: 'point', label: 'rs', start: rs, end: rs });
    if (ra != null) events.push({ type: 'point', label: 'ra (no rs)', start: ra, end: ra });
  }
  for (const [label, key] of [
    ['first arp', 'first_arp_ms'],
    ['first nd', 'first_nd_ms'],
    ['first ipv4', 'first_ipv4_ms'],
    ['first ipv6', 'first_ipv6_ms'],
  ]) {
    const t = off(key);
    if (t != null) events.push({ type: 'point', label, start: t, end: t });
  }
  if (events.length < 2) return null;
  events.sort((a, b) => a.start - b.start);
  return events;
}

function staTimelineRows(u) {
  const events = staTimelineEvents(u);
  if (!events) return null;
  return events.map(e => {
    const late = e.type === 'point'
      ? (e.start < STA_TIMELINE_TARGET_MS ? '' : e.start <= STA_CONNECT_WINDOW_MS ? ' (>=1s)' : ' (late)')
      : (e.end < STA_TIMELINE_TARGET_MS ? '' : e.end <= STA_CONNECT_WINDOW_MS ? ' (>=1s)' : ' (late)');
    const when = e.type === 'point'
      ? (e.start <= STA_CONNECT_WINDOW_MS ? e.start + 'ms' : fmtDurMs(e.start))
      : e.start + '-' + e.end + 'ms (' + fmtDurMs(e.end - e.start) + ')';
    return { ...e, when, late };
  });
}

function staTimings(u) {
  const n = k => staNum(u && u[k]);
  const out = [];
  for (const [label, key, start, end] of [
    ['ipv4', 'ipv4_ms', 'first_ipv4_ms', null],
    ['ipv6', 'ipv6_ms', 'first_ipv6_ms', null],
    ['dhcpv4 requests', 'dhcpv4_requests', 'dhcpv4_start_ms', null],
    ['dhcpv4 start delay', 'dhcpv4_start_delay_ms', 'dhcpv4_start_ms', null],
    ['dhcpv4 done delay', 'dhcpv4_done_delay_ms', 'dhcpv4_start_ms', 'dhcpv4_ack_ms'],
    ['dhcpv4 handshake', 'dhcpv4_handshake_ms', 'dhcpv4_start_ms', 'dhcpv4_ack_ms'],
    ['dhcpv6 requests', 'dhcpv6_requests', 'dhcpv6_start_ms', null],
    ['dhcpv6 start delay', 'dhcpv6_start_delay_ms', 'dhcpv6_start_ms', null],
    ['dhcpv6 done delay', 'dhcpv6_done_delay_ms', 'dhcpv6_start_ms', 'dhcpv6_reply_ms'],
    ['dhcpv6 handshake', 'dhcpv6_handshake_ms', 'dhcpv6_start_ms', 'dhcpv6_reply_ms'],
    ['rs count', 'rs_count', 'rs_ms', null],
    ['rs delay', 'rs_delay_ms', 'rs_ms', null],
    ['ra delay', 'ra_delay_ms', 'rs_ms', 'ra_ms'],
    ['rs to ra', 'rs_to_ra_ms', 'rs_ms', 'ra_ms'],
  ]) {
    const v = n(key);
    if (v == null) continue;
    const t = staJoinOffset(u, start);
    if (t == null) continue;
    if (end) {
      const done = staJoinOffset(u, end);
      if (done == null || done < t) continue;
    }
    const isCount = key.endsWith('requests') || key === 'rs_count';
    if (!isCount && v > STA_CONNECT_WINDOW_MS) continue;
    out.push([label, isCount ? String(v) : fmtDurMs(v)]);
  }
  return out;
}

function staFingerprints(u) {
  const out = [];
  const f = u && u.fingerprints;
  const d4 = f && f.dhcpv4;
  if (d4) {
    const prl = Array.isArray(d4.option55)
      ? d4.option55.filter(x => typeof x === 'number').map(String).join(',')
      : '';
    if (prl) out.push(['dhcpv4 opt55', prl]);
    if (typeof d4.vendor_class === 'string' && d4.vendor_class) out.push(['dhcpv4 v-c class', d4.vendor_class]);
  }
  const d6 = f && f.dhcpv6;
  if (d6 && typeof d6 === 'object' && !Array.isArray(d6)) {
    const parts = [];
    for (const [k, v] of Object.entries(d6)) {
      let val = null;
      if (typeof v === 'string' && v) val = v;
      else if (Array.isArray(v) && v.length) {
        const joined = v.filter(x => typeof x === 'number').map(String).join(',');
        if (joined) val = joined;
      }
      if (val != null) parts.push(k + '=' + val);
      if (parts.length >= 4) break;
    }
    if (parts.length) out.push(['dhcpv6', parts.join(' ')]);
  }
  const mdns = f && f.mdns;
  if (mdns) {
    for (const [label, key] of [
      ['mdns models', 'models'],
      ['mdns instances', 'instances'],
      ['mdns services', 'services'],
      ['mdns hostnames', 'hostnames'],
      ['mdns txt', 'txt'],
    ]) {
      const arr = Array.isArray(mdns[key]) ? mdns[key].filter(x => typeof x === 'string') : [];
      const joined = arr.join(', ');
      if (joined) out.push([label, joined]);
    }
  }
  return out;
}

function staDetailRows(d, u) {
  const s = k => (typeof u[k] === 'string' ? u[k] : null);
  const n = k => staNum(u[k]);
  const now = staNum(d.now_ms) ?? 0;
  const rows = [];
  const add = (label, value) => rows.push([label, value]);
  add('user', s('user') ?? '-');
  add('outer identity', s('outer_identity') ?? '-');
  add('owner', s('owner') ?? '-');
  const blacklisted = !!(d.blacklisted || u.blacklisted);
  add('blacklisted', blacklisted ? 'yes' : 'no');
  if (s('client_role')) add('client role', s('client_role'));
  if (typeof u.mac_randomized === 'boolean') add('mac randomized', u.mac_randomized ? 'yes' : 'no');
  const oui = s('vendor');
  const db = s('device_vendor');
  if (oui && db && oui === db) add('vendor', oui);
  else if (oui && db) { add('vendor (oui)', oui); add('vendor (db)', db); }
  else if (oui) add('vendor', oui);
  else if (db) add('vendor (db)', db);
  if (n('last_seen_ms') != null) add('last seen', fmtAgoMs(now, n('last_seen_ms')));
  add('band', fmtBandChan(u.band, u.channel, u.channel_width_mhz));
  const ty = s('device_type') ?? '-';
  const model = s('device_model_name') ?? s('device_model');
  add('device', model ? ty + ' (' + model + ')' : ty);
  for (const [label, key] of [
    ['device os', 'device_os'],
    ['device db', 'device_db'],
    ['confidence', 'device_confidence'],
  ]) {
    if (s(key)) add(label, s(key));
  }
  const evidence = Array.isArray(u.device_evidence) ? u.device_evidence.filter(x => typeof x === 'string') : [];
  if (evidence.length) add('evidence', evidence.join(', '));
  const conflicts = Array.isArray(u.device_conflicts) ? u.device_conflicts.filter(x => typeof x === 'string') : [];
  if (conflicts.length) add('conflicts', conflicts.join(', '));
  add('session', 'ssid=' + (s('ssid') ?? '-') + ' ap=' + (s('ap') ?? '-') + ' vlan=' + (n('vlan') ?? '-'));
  add('addresses', (s('ipv4') ?? '-') + ' · ' + (s('ipv6') ?? '-'));
  if (s('suite')) add('pairwise suite', s('suite'));
  if (s('tk')) add('tk', s('tk'));
  const authAt = staJoinOffset(u, 'auth_at_ms');
  const authorizedAt = staJoinOffset(u, 'authorized_at_ms');
  const authTime = authAt != null ? authAt + 'ms to auth'
    : authorizedAt != null ? authorizedAt + 'ms to port authorization' : null;
  const method = s('auth_method');
  let auth;
  if (method && authTime) auth = method + ', ' + authTime;
  else if (method) auth = method + ', initial timing unavailable';
  else if (authTime) auth = authTime;
  else auth = 'initial timing unavailable';
  add('auth', auth);
  if (n('auth_failures') != null) add('auth failures', String(n('auth_failures')));
  const trouble = Array.isArray(u.trouble) ? u.trouble.filter(x => typeof x === 'string') : [];
  add('trouble', trouble.length ? trouble.join(', ') : '-');
  const dc = n('disconnect_count');
  let disconnects = '-';
  if (dc != null) {
    const reason = n('last_disconnect_reason');
    const at = n('last_disconnect_ms');
    if (reason != null && at != null) disconnects = dc + ' (last reason ' + reason + ', ' + fmtAgoMs(now, at) + ')';
    else if (reason != null) disconnects = dc + ' (last reason ' + reason + ')';
    else disconnects = String(dc);
  }
  add('disconnects', disconnects);
  if (n('fast_reconnects') != null) add('fast reconnects', String(n('fast_reconnects')));
  if (n('assoc_ms') != null) add('associated', fmtAgoMs(now, n('assoc_ms')));
  for (const [label, key] of [
    ['last dhcpv4 ack', 'dhcpv4_ack_ms'],
    ['last dhcpv6 reply', 'dhcpv6_reply_ms'],
    ['last ra', 'ra_ms'],
    ['last auth', 'auth_at_ms'],
  ]) {
    const t = n(key), a = n('assoc_ms');
    if (t != null && a != null && t < a) add(label, fmtAgoMs(now, t));
  }
  return rows;
}

function renderKeyValueTable(el, rows) {
  const tbody = mk('tbody');
  for (const [k, v] of rows) {
    tbody.appendChild(mk('tr', null, mk('th', null, k), mk('td', null, v)));
  }
  el.replaceChildren(mk('table', null, tbody));
}

function renderStaTimeline(el, u) {
  const rows = staTimelineRows(u);
  if (!rows) {
    el.replaceChildren(mk('div', { class: 'muted' },
      staNum(u.assoc_ms) != null ? 'no auth, DHCP or RS timing observed' : 'association time unavailable'));
    return;
  }
  const rowH = 26, top = 30, left = 180, plotW = 560, rightX = left + plotW + 14;
  const width = 1040, height = top + rows.length * rowH + 8;
  const x = t => left + Math.min(t, STA_TIMELINE_TARGET_MS) / STA_TIMELINE_TARGET_MS * plotW;
  const svg = svgEl('svg', {
    class: 'sta-timeline-svg', viewBox: '0 0 ' + width + ' ' + height,
    role: 'img', 'aria-label': 'Connection timeline since association',
  });
  for (const [ms, label, anchor] of [[0, '0ms', 'start'], [250, '250ms', 'middle'], [500, '500ms', 'middle'], [750, '750ms', 'middle'], [1000, '1s', 'end']]) {
    const gx = x(ms);
    svg.appendChild(svgEl('line', { class: 'sta-tl-grid', x1: gx, y1: top - 8, x2: gx, y2: height - 4 }));
    svg.appendChild(svgEl('text', { class: 'sta-tl-axis', x: gx, y: 12, 'text-anchor': anchor, text: label }));
  }
  rows.forEach((row, i) => {
    const y = top + i * rowH + 14;
    svg.appendChild(svgEl('text', { class: 'sta-tl-label', x: 8, y: y + 4, text: row.label }));
    svg.appendChild(svgEl('line', { class: 'sta-tl-track', x1: left, y1: y, x2: left + plotW, y2: y }));
    const point = (px, late) => late
      ? svgEl('path', { class: 'sta-tl-late', d: 'M ' + (px - 5) + ' ' + (y - 5) + ' L ' + (px + 5) + ' ' + y + ' L ' + (px - 5) + ' ' + (y + 5) + ' Z' })
      : svgEl('circle', { class: 'sta-tl-point', cx: px, cy: y, r: 4.5 });
    if (row.type === 'point') {
      const late = row.start >= STA_TIMELINE_TARGET_MS;
      const px = late ? left + plotW - 5 : x(row.start);
      svg.appendChild(point(px, late));
    } else {
      let sx, ex;
      if (row.start >= STA_TIMELINE_TARGET_MS) {
        sx = left + plotW - 26;
        ex = left + plotW - 5;
      } else {
        sx = x(row.start);
        ex = row.end >= STA_TIMELINE_TARGET_MS ? left + plotW - 5 : x(row.end);
      }
      if (ex > sx) {
        svg.appendChild(svgEl('line', { class: 'sta-tl-span', x1: sx, y1: y, x2: ex, y2: y }));
      }
      svg.appendChild(point(sx, false));
      svg.appendChild(point(ex, row.end >= STA_TIMELINE_TARGET_MS));
    }
    svg.appendChild(svgEl('text', { class: 'sta-tl-time', x: rightX, y: y + 4, text: row.when + row.late }));
  });
  el.replaceChildren(svg);
}

function locateNoteText(fix) {
  if (!fix) return '';
  const where = fix.coarse ? ' near serving AP on floor ' : ' on floor ';
  const br = locateBearings.length ? ' · ' + locateBearings.length + ' bearing vector' + (locateBearings.length === 1 ? '' : 's') : '';
  return 'Located client ' + (fix.mac || 'client') + where + fix.floor +
    ' (±' + Math.round(Number(fix.radius_mm || 0)) + ' mm)' + br;
}

function updateLocateNote() {
  const el = $('fp-locate-note');
  if (el) el.textContent = locateNoteText(locateFix);
}

function donut(el, data) {
  data = (data || []).filter(x => (x.value || 0) > 0);
  const total = data.reduce((a,b)=>a+(b.value||0),0);
  if (!total) { el.replaceChildren(emptyNode('No data')); return; }
  let start = -Math.PI/2;
  const c = 50, r = 40, sw = 14;
  const svg = svgEl('svg', { width: 110, height: 110, viewBox: '0 0 100 100' });
  data.forEach((d, i) => {
    const frac = d.value / total;
    const end = start + frac * Math.PI * 2;
    const color = PALETTE[i % PALETTE.length];
    if (frac >= 0.9999) {
      svg.appendChild(svgEl('circle', { cx: c, cy: c, r: r, fill: 'none', stroke: color, 'stroke-width': sw }));
    } else {
      const large = frac > 0.5 ? 1 : 0;
      const x1 = c + r*Math.cos(start), y1 = c + r*Math.sin(start);
      const x2 = c + r*Math.cos(end), y2 = c + r*Math.sin(end);
      svg.appendChild(svgEl('path', { d: 'M '+x1.toFixed(2)+' '+y1.toFixed(2)+' A '+r+' '+r+' 0 '+large+' 1 '+x2.toFixed(2)+' '+y2.toFixed(2), fill: 'none', stroke: color, 'stroke-width': sw }));
    }
    start = end;
  });
  svg.appendChild(svgEl('text', { x: 50, y: 54, 'text-anchor': 'middle', 'font-size': 13, fill: '#1f2933' }, String(total)));
  const legend = mk('div', { class: 'legend' });
  data.forEach((d, i) => {
    legend.appendChild(mk('div', null,
      mk('span', { class: 'dot dot-' + (i % 10) }), String(d.label) + ': ', mk('b', null, d.value)));
  });
  el.replaceChildren(svg, legend);
}

function barList(el, rows, unit, colorFn, opts={}) {
  rows = (rows || []).filter(r => typeof r.value === 'number' && isFinite(r.value));
  if (!rows.length) { el.replaceChildren(emptyNode('No data')); return; }
  // Percent bars are absolute: 100% must be a full bar regardless of the
  // busiest row. Everything else stays relative to the max.
  const max = opts.fullScale ? 100 : Math.max(...rows.map(r => Math.abs(r.value)), 1e-9);
  const nodes = rows.map(r => {
    const pct = Math.min(100, Math.abs(r.value)/max*100);
    const cls = colorFn ? colorFn(r.value) : '';
    const label = r.label || r.ap || '';
    const val = Math.abs(r.value) < 1 ? r.value.toFixed(3) : r.value.toFixed(1);
    const fill = mk('div', { class: 'bar-fill ' + cls });
    fill.style.width = pct.toFixed(1) + '%';
    const row = mk('div', { class: 'bar-row' + (r.ap ? ' clickable' : ''), 'data-ap': r.ap || null },
      mk('div', { class: 'bar-label', title: label }, label),
      mk('div', { class: 'bar-track' }, fill),
      mk('div', null, val + ' ' + (unit || '')));
    if (r.ap) row.addEventListener('click', () => gotoAp(r.ap));
    return row;
  });
  el.replaceChildren(...nodes);
}

// Render width for the time-series charts: the panel's actual content
// width, so charts fill their panel exactly. Re-measured on every draw and
// re-drawn by the ResizeObserver below whenever the panel changes size —
// that also covers the first layout of a freshly-shown tab (width 0 until
// then) and window resizes.
const CHART_MIN_W = 420;
function chartWidth(el) {
  const host = el.closest('.panel') || el;
  let w = Math.floor(host.getBoundingClientRect().width) - 26; // panel padding
  if (!w || w < CHART_MIN_W) w = CHART_MIN_W;
  return w;
}

function lineChart(el, pts, color) {
  registerChart(el, () => lineChart(el, pts, color));
  if (!pts || pts.length < 2) { el.replaceChildren(emptyNode('No time-series data')); return; }
  const w = chartWidth(el), h=210,padL=48,padT=16,padB=18;
  const xs = i => padL + i*(w-padL-14)/(pts.length-1);
  const vals = pts.map(p => p.value);
  let min = Math.min(...vals), max = Math.max(...vals);
  if (max === min) { max += 1; min -= 1; }
  const span = max - min;
  const plotH = h - padT - padB;
  const ys = v => padT + (max - v)/span*plotH;
  const d = pathWithGaps(pts, p => xs(pts.indexOf(p)), p => ys(p.value));
  const svg = svgEl('svg', { width: '100%', height: h, viewBox: '0 0 '+w+' '+h, preserveAspectRatio: 'xMinYMid meet' });
  [0,0.25,0.5,0.75,1].forEach(t => {
    const y = padT + plotH*t;
    svg.appendChild(svgEl('line', { x1: padL, y1: y.toFixed(1), x2: w-14, y2: y.toFixed(1), stroke: '#e7ecf2' }));
    svg.appendChild(svgEl('text', { x: 2, y: (y+4).toFixed(1), 'font-size': 9, fill: '#5b6776' }, (max-(max-min)*t).toFixed(1)));
  });
  svg.appendChild(svgEl('path', { d: d, fill: 'none', stroke: color, 'stroke-width': 2 }));
  svg.appendChild(svgEl('text', { x: w-14, y: h-6, 'text-anchor': 'end', 'font-size': 10, fill: '#5b6776' }, pts.length + ' points'));
  el.replaceChildren(svg);
}

// Base sampling resolution of a time series: the smallest interval that
// occurs. A mean (or even a median, once a series has more gaps than
// samples) gets dominated by the gaps themselves; the minimum is the
// collector's true cadence and is what "too far apart" must be measured
// against.
function baseInterval(sortedT) {
  let best = Infinity;
  for (let i = 1; i < sortedT.length; i++) {
    const dt = sortedT[i] - sortedT[i-1];
    if (dt > 0 && dt < best) best = dt;
  }
  return best === Infinity ? 0 : best;
}

// Build one SVG path from time-ordered points, breaking the line wherever
// consecutive samples are more than 2.5× the base sampling interval apart.
// Without this, telemetry gaps (AP reboot, collector outage, quiet radio)
// get a straight invented line bridging them, which reads as real data.
function pathWithGaps(pts, xOf, yOf) {
  const ts = pts.map(p => p.t_ms);
  const base = baseInterval(ts) || 0;
  const threshold = base > 0 ? base * 2.5 : Infinity;
  let d = '';
  let prevT = null, prevX = null, prevY = null, started = false;
  for (const p of pts) {
    const x = xOf(p), y = yOf(p);
    const gap = prevT !== null && threshold !== Infinity && (p.t_ms - prevT) > threshold;
    if (!started || gap) { d += (started ? ' M' : 'M') + x.toFixed(1) + ' ' + y.toFixed(1); started = true; }
    else { d += 'L' + x.toFixed(1) + ' ' + y.toFixed(1); }
    prevT = p.t_ms; prevX = x; prevY = y;
  }
  return d;
}

function lineChartMulti(el, series, unitFmt, includeZero=true) {
  registerChart(el, () => lineChartMulti(el, series, unitFmt, includeZero));
  const pts = series.flatMap(s => s.points || []);
  if (!pts.length) { el.replaceChildren(emptyNode('No time-series data')); return; }
  const w = chartWidth(el), h=210,padL=78,padT=16,padB=18;
  const allT = [...new Set(pts.map(p=>p.t_ms))].sort((a,b)=>a-b);
  const xs = t => padL + (allT.length<=1?0:(t-allT[0])/(allT[allT.length-1]-allT[0]))*(w-padL-14);
  const vals = pts.map(p=>p.value);
  let max = Math.max(...vals), min = Math.min(...vals);
  if (includeZero) { max = Math.max(0, max); min = Math.min(0, min); }
  if (max === min) { max += 1; min -= 1; }
  if (!includeZero) { const padv = (max - min) * 0.12; max += padv; min -= padv; }
  const span = max - min;
  const plotH = h - padT - padB;
  const ys = v => padT + (max - v) / span * plotH;
  const svg = svgEl('svg', { width: '100%', height: h, viewBox: '0 0 '+w+' '+h, preserveAspectRatio: 'xMinYMid meet' });
  [0,0.25,0.5,0.75,1].forEach(t => {
    const v = Number.isFinite(max - t*span) ? max - t*span : 0;
    const y = padT + t*plotH;
    const lbl = unitFmt ? unitFmt(v) : v.toFixed(1);
    svg.appendChild(svgEl('line', { x1: padL, y1: y.toFixed(1), x2: w-14, y2: y.toFixed(1), stroke: '#e7ecf2' }));
    svg.appendChild(svgEl('text', { x: 2, y: (y+4).toFixed(1), 'font-size': 9, fill: '#5b6776' }, lbl));
  });
  if (min < 0 && max > 0) {
    svg.appendChild(svgEl('line', { x1: padL, y1: ys(0).toFixed(1), x2: w-14, y2: ys(0).toFixed(1), stroke: '#b8c4d0', 'stroke-dasharray': '3,3' }));
  }
  series.forEach(s => {
    const ps = (s.points||[]).slice().sort((a,b)=>a.t_ms-b.t_ms);
    if (ps.length < 2) return;
    const d = pathWithGaps(ps, p => xs(p.t_ms), p => ys(p.value));
    svg.appendChild(svgEl('path', { d: d, fill: 'none', stroke: s.color, 'stroke-width': 2 }));
  });
  const legend = mk('div', { class: 'legend' });
  series.forEach(s => {
    const dot = mk('span', { class: 'dot' });
    dot.style.background = s.color;
    legend.appendChild(mk('span', { class: 'legend-item' }, dot, s.label));
  });
  el.replaceChildren(svg, legend);
}

// Stacked area chart for composition over time (e.g. associated clients per
// SSID). Each series is filled from the cumulative total of the series below
// it, so the top edge is the total. Telemetry gaps break the filled areas
// instead of interpolating across them.
function stackedAreaChart(el, series, unitFmt) {
  registerChart(el, () => stackedAreaChart(el, series, unitFmt));
  const list = (series || [])
    .map((s, i) => ({
      label: s.ssid || s.label || ('series ' + (i + 1)),
      color: s.color || PALETTE[i % PALETTE.length],
      points: (s.points || []).slice().sort((a, b) => a.t_ms - b.t_ms),
    }))
    .filter(s => s.points.length);
  if (!list.length) { el.replaceChildren(emptyNode('No time-series data')); return; }
  const allT = [...new Set(list.flatMap(s => s.points.map(p => p.t_ms)))].sort((a, b) => a - b);
  const w = chartWidth(el), h = 210, padL = 48, padT = 16, padB = 18;
  const xs = t => padL + (allT.length <= 1 ? 0 : (t - allT[0]) / (allT[allT.length - 1] - allT[0])) * (w - padL - 14);
  const maps = list.map(s => new Map(s.points.map(p => [p.t_ms, Math.max(0, p.value)])));
  const vals = maps.map(m => allT.map(t => m.get(t) || 0));
  const totals = allT.map((_, i) => vals.reduce((a, v) => a + v[i], 0));
  const max = Math.max(...totals, 1);
  const plotH = h - padT - padB;
  const ys = v => padT + (max - v) / max * plotH;
  const svg = svgEl('svg', { width: '100%', height: h, viewBox: '0 0 ' + w + ' ' + h, preserveAspectRatio: 'xMinYMid meet' });
  [0, 0.25, 0.5, 0.75, 1].forEach(t => {
    const v = max * (1 - t);
    const y = padT + t * plotH;
    const lbl = unitFmt ? unitFmt(v) : v.toFixed(0);
    svg.appendChild(svgEl('line', { x1: padL, y1: y.toFixed(1), x2: w - 14, y2: y.toFixed(1), stroke: '#e7ecf2' }));
    svg.appendChild(svgEl('text', { x: 2, y: (y + 4).toFixed(1), 'font-size': 9, fill: '#5b6776' }, lbl));
  });
  const base = baseInterval(allT);
  const threshold = base > 0 ? base * 2.5 : Infinity;
  const segs = [];
  let cur = [];
  allT.forEach((t, i) => {
    if (cur.length && threshold !== Infinity && (t - allT[cur[cur.length - 1]]) > threshold) {
      segs.push(cur); cur = [];
    }
    cur.push(i);
  });
  if (cur.length) segs.push(cur);
  const lower = (si, ti) => {
    let v = 0;
    for (let k = 0; k < si; k++) v += vals[k][ti];
    return v;
  };
  list.forEach((s, si) => {
    segs.forEach(seg => {
      const top = [], bottom = [];
      seg.forEach(ti => {
        const lo = lower(si, ti), hi = lo + vals[si][ti];
        top.push(xs(allT[ti]).toFixed(1) + ' ' + ys(hi).toFixed(1));
        bottom.push(xs(allT[ti]).toFixed(1) + ' ' + ys(lo).toFixed(1));
      });
      let d = 'M' + top[0];
      for (let i = 1; i < top.length; i++) d += 'L' + top[i];
      for (let i = bottom.length - 1; i >= 0; i--) d += 'L' + bottom[i];
      d += 'Z';
      svg.appendChild(svgEl('path', { d, fill: s.color, 'fill-opacity': '0.55', stroke: s.color, 'stroke-width': '1' }));
    });
  });
  const legend = mk('div', { class: 'legend' });
  list.forEach(s => {
    const dot = mk('span', { class: 'dot' });
    dot.style.background = s.color;
    legend.appendChild(mk('span', { class: 'legend-item' }, dot, s.label));
  });
  el.replaceChildren(svg, legend);
}

function renderApStatusTable(el, rows) {
  const thead = mk('thead');
  thead.appendChild(mk('tr', null, ['AP','Status','Model','Endpoint','Clients','Channels','Max airtime','Max noise',''].map(h => mk('th', null, h))));
  const tbody = mk('tbody');
  (rows || []).forEach(a => {
    const tr = mk('tr', { class: 'clickable', 'data-ap': a.name });
    tr.appendChild(mk('td', null, mk('span', { class: 'ap-link', 'data-action': 'open-ap', 'data-ap': a.name }, a.name)));
    tr.appendChild(mk('td', null, mk('span', { class: 'pill ' + a.status }, a.status)));
    tr.appendChild(mk('td', null, a.model || '-'));
    tr.appendChild(mk('td', null, a.endpoint || '-'));
    tr.appendChild(mk('td', null, a.clients));
    tr.appendChild(mk('td', null, (a.channels || []).join(', ') || '-'));
    tr.appendChild(mk('td', null, a.max_airtime != null ? a.max_airtime.toFixed(2) : '-'));
    tr.appendChild(mk('td', null, a.max_noise_dbm != null ? a.max_noise_dbm.toFixed(1) : '-'));
    tr.appendChild(mk('td', null, mk('button', { class: 'primary', 'data-action': 'open-ap', 'data-ap': a.name }, 'Details')));
    tr.addEventListener('click', ev => { if (ev.target.closest('[data-action]')) return; gotoAp(a.name); });
    tbody.appendChild(tr);
  });
  el.replaceChildren(thead, tbody);
}

function gotoAp(name) { goto('/ap/' + encodeURIComponent(name)); }
async function renderAp(name) {
  showTab('ap');
  $('ap-title').textContent = 'AP ' + name;
  $('ap-reasons').replaceChildren(mk('span', { class: 'muted' }, 'Loading…'));
  try {
    const range = $('ov-range') ? ($('ov-range').value || 21600) : 21600;
    const d = await api('/v1/ui/ap/' + encodeURIComponent(name) + '?range=' + encodeURIComponent(range));
    const vlanMap = d.vlan_names || {};
    $('ap-status').replaceChildren(mk('span', { class: 'pill ' + d.status }, d.status));
    const reasons = d.status_reasons || [];
    if (reasons.length) {
      const ul = mk('ul');
      reasons.forEach(r => ul.appendChild(mk('li', null, r)));
      $('ap-reasons').replaceChildren(ul);
    } else {
      $('ap-reasons').replaceChildren(mk('span', { class: 'ok' }, 'No problems detected.'));
    }
    const fmtBps = b => b == null ? '-' : (b >= 1e9 ? (b/1e9).toFixed(2)+' Gbit/s' : b >= 1e6 ? (b/1e6).toFixed(2)+' Mbit/s' : b >= 1e3 ? (b/1e3).toFixed(1)+' kbit/s' : b.toFixed(0)+' bit/s');
    const sw = d.switch || {};
    const lk = d.link || {};
    const mt = d.mtu_probe || {};
    const poe = d.lldp || {};
    $('ap-cards').replaceChildren(...cardNodes([
      ['Model', d.model || '-'], ['Endpoint', d.endpoint || '-'], ['Clients', d.clients_count],
      ['Total bandwidth', fmtBps(d.bandwidth_total_bps || 0)], ['RX bandwidth', fmtBps(d.bandwidth_rx_bps || 0)], ['TX bandwidth', fmtBps(d.bandwidth_tx_bps || 0)],
      ['Max airtime', (d.max_airtime ?? 0).toFixed(2) + '%'], ['Max noise', d.max_noise_dbm != null ? d.max_noise_dbm.toFixed(1) + ' dBm' : '-'],
      ['Switch', sw.name || sw.mgmt_ip || sw.id || '-'], ['Switch port', sw.port_id || '-'],
      ['Link', (lk.speed_mbps ? lk.speed_mbps + ' Mbit/s' : '-') + ' / MTU ' + (lk.mtu ?? '-')],
      ['PoE', poe.poe_power_mw != null ? (poe.poe_power_mw / 1000).toFixed(1) + ' W' : '-'],
      ['Path MTU to controller', mt.path_mtu != null ? mt.path_mtu + ' / expected ' + ((mt.expected_mtu ?? 0) > 0 ? mt.expected_mtu : '-') : '-'],
    ]));
    const fmtBpsAxis = v => { const a=Math.abs(v); const s=v<0?'-':''; return s+(a>=1e9?(a/1e9).toFixed(1)+' Gbit/s':a>=1e6?(a/1e6).toFixed(1)+' Mbit/s':a>=1e3?(a/1e3).toFixed(1)+' kbit/s':a.toFixed(0)+' bit/s'); };
    lineChartMulti($('ap-chart-bandwidth'), [
      {label:'RX', color:'#0b6bcb', points:(d.bandwidth_series||[]).map(p=>({t_ms:p.t_ms,value:p.rx_bps}))},
      {label:'TX (negative)', color:'#1a7f37', points:(d.bandwidth_series||[]).map(p=>({t_ms:p.t_ms,value:-p.tx_bps}))},
    ], fmtBpsAxis);
    const radioSeries = (arr, transform) => (arr || []).map((s,i) => ({label:s.device, color:PALETTE[i % PALETTE.length], points:(s.points||[]).map(p=>({t_ms:p.t_ms, value: transform ? transform(Number.isFinite(p.value) ? p.value : 0) : p.value}))}));
    lineChartMulti($('ap-chart-noise'), radioSeries(d.noise_series), v => v.toFixed(0) + ' dBm', false);
    lineChartMulti($('ap-chart-airtime'), radioSeries(d.airtime_series), v => v.toFixed(0) + '%');
    lineChartMulti($('ap-chart-clients'), [{label:'clients', color:'#0b6bcb', points:(d.clients_series||[]).map(p=>({t_ms:p.t_ms, value:p.value}))}], v => v.toFixed(0));
    table($('ap-bfd'), ['Controller', 'BFD'], Object.entries(d.bfd || {}).map(([k,v]) => [k, v ? 'up' : 'DOWN']));
    table($('ap-radios'), ['Device', 'Band', 'Section', 'Channel MHz', 'Width MHz'], (d.radios || []).map(r => [r.phy || '-', r.band || '-', r.uci_section || '-', r.channel_mhz || '-', r.width_mhz || '-']));
    const ifaceMetrics = new Map((d.interfaces || []).map(i => [i.device, i]));
    table($('ap-bsses'), ['Device', 'Band', 'Channel', 'Op class', 'SSID', 'BSSID', 'Airtime', 'Noise dBm'], (d.bsses || []).map(b => {
      const m = ifaceMetrics.get(b.iface);
      return [b.iface, opClassBand(b.op_class), b.channel ?? '-', b.op_class ?? '-', b.ssid || '-', b.bssid || '-', m && m.airtime_utilization != null ? m.airtime_utilization.toFixed(2) + '%' : '-', m && m.noise_dbm != null ? m.noise_dbm.toFixed(1) : '-'];
    }));
    const clients = d.clients || [];
    table($('ap-clients'), ['STA','User','Outer identity','SSID','Band / Ch','VLAN','IPv4','IPv6','Signal','TX Mbit/s','RX Mbit/s','Expected bps','Retries','Failed'], clients.map(c => [
      c.mac, c.user || '-', c.outer_identity || '-', c.ssid || '-', fmtBandChan(c.band, c.channel, c.channel_width_mhz), fmtVlan(c.vlan, vlanMap), c.ipv4 || '-', c.ipv6 || '-',
      c.signal_dbm != null ? c.signal_dbm.toFixed(1) : '-', c.tx_bitrate_mbps != null ? c.tx_bitrate_mbps.toFixed(1) : '-',
      c.rx_bitrate_mbps != null ? c.rx_bitrate_mbps.toFixed(1) : '-', c.expected_bps != null ? c.expected_bps.toFixed(0) : '-',
      c.tx_retries ?? '-', c.tx_failed ?? '-'
    ]), (i, row) => gotoSta(row[0]), {sortable:true, defaultSort:1});
    table($('ap-logs'), ['time','event','ifname','message'], (d.logs || []).map(l => [new Date(l.ts_ms).toISOString(), l.event, l.ifname, l.message]));
  } catch(e) { $('ap-reasons').replaceChildren(mk('span', { class: 'bad' }, e.message)); }
}

// Remember the last dataset per chart so a window resize can re-render at
// the new panel width without refetching.
let lastCharts = []; // {el, draw: () => void}
function registerChart(el, draw) {
  const known = lastCharts.find(c => c.el === el);
  if (known) { known.draw = draw; } else { lastCharts.push({ el, draw }); observeChart(el); }
}

async function loadOverview() {
  try {
    const range = $('ov-range').value || 21600;
    const d = await api('/v1/ui/dashboard?range=' + encodeURIComponent(range));
    vlanNames = d.vlan_names || {};
    const fmtBps = b => b == null ? '-' : (b >= 1e9 ? (b/1e9).toFixed(2)+' Gbit/s' : b >= 1e6 ? (b/1e6).toFixed(2)+' Mbit/s' : b >= 1e3 ? (b/1e3).toFixed(1)+' kbit/s' : b.toFixed(0)+' bit/s');
    $('ov-cards').replaceChildren(...cardNodes([
      ['APs', d.aps_total], ['Online', d.aps_online], ['Warning', d.aps_warning], ['Offline', d.aps_offline],
      ['Clients', d.clients_total], ['Total bandwidth', fmtBps(d.bandwidth_total_bps || 0)],
      ['RX bandwidth', fmtBps(d.bandwidth_rx_bps || 0)], ['TX bandwidth', fmtBps(d.bandwidth_tx_bps || 0)],
      ['2.4 GHz', d.clients_2g], ['5 GHz', d.clients_5g], ['6 GHz', d.clients_6g],
      ['Telemetry', d.telemetry_available ? 'online' : 'unavailable'],
    ]));
    $('ov-updated').textContent = 'Updated ' + new Date(d.now_ms).toISOString() + (d.telemetry_error ? ' — telemetry unavailable' : '');
    const issues = d.issues || [];
    if (!issues.length) {
      $('ov-issues').replaceChildren(mk('span', { class: 'ok' }, 'No issues detected.'));
    } else {
      table($('ov-issues'), ['Severity','Type','Users','Subject','Message','Since'], issues.map(i => [
        i.severity, i.kind, i.impact ?? 0, i.subject || '-', i.message || '-', i.since_ms ? new Date(i.since_ms).toISOString() : '-'
      ]), null, {sortable:true, defaultSort:0});
    }
    donut($('chart-ap-status'), d.ap_status_pie);
    donut($('chart-band'), d.clients_by_band);
    donut($('chart-ssid'), d.clients_by_ssid);
    donut($('chart-vlan'), (d.clients_by_vlan || []).map(x => ({...x, label: fmtVlan(x.label, d.vlan_names || {})})));
    donut($('chart-area'), d.clients_by_area);
    barList($('top-aps-clients'), (d.top_aps_by_clients||[]).map(x=>({label:x.ap, value:x.value, ap:x.ap})), 'clients');
    barList($('top-aps-bandwidth'), (d.top_aps_by_bandwidth||[]).map(x=>({label:x.ap, value:x.value, ap:x.ap})), 'bit/s');
    barList($('top-aps-airtime'), (d.top_aps_by_airtime||[]).map(x=>({label:x.ap+(x.device?' / '+x.device:''), value:x.value, ap:x.ap})), '%', v=>v>70?'bad':v>40?'warn':'', {fullScale:true});
    barList($('top-aps-noise'), (d.top_aps_by_noise||[]).map(x=>({label:x.ap+(x.device?' / '+x.device:''), value:x.value, ap:x.ap})), 'dBm');
    barList($('top-channels-airtime'), (d.top_channels_by_airtime||[]).map(x=>({label:x.band+' / ch '+x.channel+' ('+x.hosts+' APs)', value:x.max_airtime})), '%', v=>v>70?'bad':v>40?'warn':'', {fullScale:true});
    barList($('top-channels-noise'), (d.top_channels_by_noise||[]).map(x=>({label:x.band+' / ch '+x.channel+' ('+x.hosts+' APs)', value:x.max_noise_dbm??-100})), 'dBm');
    const worst = d.top_clients_worst_goodput || [];
    table($('top-clients-goodput'), ['STA','User','AP','Band','Est down','Est up','Signal dBm','Airtime','Active clients'],
      worst.map(c => [c.mac, c.user || '-', c.ap || '-', c.band || '-', fmtBps(c.estimated_downlink_bps), fmtBps(c.estimated_uplink_bps), c.signal_dbm != null ? c.signal_dbm.toFixed(1) : '-', c.airtime_utilization_pct != null ? c.airtime_utilization_pct.toFixed(1)+'%' : 'n/a', c.active_clients_on_radio]),
      (i, row) => gotoSta(row[0]), {sortable:true, defaultSort:4});
    lineChart($('chart-airtime'), d.airtime_series, '#0b6bcb');
    lineChart($('chart-noise'), d.noise_series, '#1a7f37');
    const fmtBpsAxis = v => { const a=Math.abs(v); const s=v<0?'-':''; return s+(a>=1e9?(a/1e9).toFixed(1)+' Gbit/s':a>=1e6?(a/1e6).toFixed(1)+' Mbit/s':a>=1e3?(a/1e3).toFixed(1)+' kbit/s':a.toFixed(0)+' bit/s'); };
    lineChartMulti($('chart-bandwidth'), [
      {label:'RX', color:'#0b6bcb', points:(d.bandwidth_series||[]).map(p=>({t_ms:p.t_ms,value:p.rx_bps}))},
      {label:'TX (negative)', color:'#1a7f37', points:(d.bandwidth_series||[]).map(p=>({t_ms:p.t_ms,value:-p.tx_bps}))},
    ], fmtBpsAxis);
    stackedAreaChart($('chart-assoc-ssid'), d.associations_by_ssid_series || [], v => v.toFixed(0));
    renderApStatusTable($('ov-aps'), d.ap_status);
    table($('ov-controllers'), ['Controller','Local IP','Uplink'], d.controllers.map(c=>[c.controller,c.local_ip||'-',c.uplink_healthy?'healthy':'DOWN']));
    table($('ov-clients'), ['STA','User','Vendor','Device','Outer identity','SSID','Band / Ch','VLAN','IPv4','IPv6','AP','Owner'], d.users.map(u=>[u.mac,u.user||'-',u.vendor||'-',fmtDevice(u),u.outer_identity||'-',u.ssid||'-',fmtBandChan(u.band,u.channel,u.channel_width_mhz),fmtVlan(u.vlan,d.vlan_names||{}),u.ipv4||'-',u.ipv6||'-',u.ap||'-',u.owner||'-']), (i,row)=>gotoSta(row[0]), {sortable:true, defaultSort:1, maxRows: 200});
    status('loaded');
  } catch(e) { status(e.message,'bad'); }
}

// --- Clients tab: one table, two modes (active associations / past 24h).
// Scaled for very large fleets: datasets are fetched once per mode and
// cached, filters of 3+ characters are executed server-side (the unfiltered
// sets are capped), and only the first ROW_CAP rows are rendered.
const ROW_CAP = 500;
let clientsMode = 'active';
let clientsFilter = '';
let clientsFilterTimer = null;
let clientsSeq = 0;
let clientsCache = {};   // mode -> raw unfiltered dataset
let clientsTotal = {};   // mode -> total clients server-side (may exceed cache)

function initClientsTab() {
  setClientsMode(clientsMode, { fresh: false });
  loadBlacklist();
}

// --- mDNS inventory: one table with area/service filters. Data comes from
// /v1/ui/mdns/inventory (passive observations + whitelist status); the
// filters are server-side for area, client-side for service substring.
let mdnsCache = null;

async function loadMdnsInventory() {
  // Areas come from the fleet config (via /v1/ui/areas), independent of the
  // floorplan tab's loadFloorData — this tab must work standalone.
  try {
    const ar = await api('/v1/ui/areas');
    areas = (ar.areas || []).map(a => ({ name: a.name, description: a.description || null }));
    areas.sort((x, y) => x.name.localeCompare(y.name));
  } catch(e) { /* keep previous */ }
  const note = $('mdns-note');
  const area = $('mdns-area-filter') ? $('mdns-area-filter').value : '';
  const svc = $('mdns-service-filter') ? $('mdns-service-filter').value.trim() : '';
  const params = new URLSearchParams();
  if (area) params.set('area', area);
  if (svc) params.set('service', svc);
  try {
    const d = await api('/v1/ui/mdns/inventory' + (params.toString() ? '?' + params.toString() : ''));
    mdnsCache = d;
    drawMdnsInventory(d);
  } catch(e) { if (note) note.textContent = e.message; }
}

// Whitelist (or unwhitelist) one observed mDNS device. The entry lands in
// the candidate fleet config (mdns-devices block). The whitelist semantics
// are "where may clients look this device up" — NOT where the device is:
// a wired printer is seen on some VLAN but must be reachable from every
// area whose clients need it. So whitelisting grants ALL declared areas by
// default; restricting an entry is a follow-up edit (CLI or a future
// per-row area picker). Unwhitelisting deletes the whole device entry.
async function mdnsToggleApprove(el) {
  const mac = el.dataset.mac;
  const name = el.dataset.name;
  const approved = el.dataset.approved === '1';
  // Rows are (MAC, VLAN) observations; entries are isolated per pair, so
  // look the row's own record up by both.
  const vlan = el.dataset.vlan != null && el.dataset.vlan !== '' ? Number(el.dataset.vlan) : null;
  const dev = ((mdnsCache && mdnsCache.devices) || []).find(x => x.mac === mac &&
    (x.vlan == null ? vlan == null : Number(x.vlan) === vlan));
  if (approved) {
    // Removal is a single, easily reversible action — no confirmation.
    try {
      await api('/v1/ui/config/delete', {method:'POST', body: JSON.stringify({path: 'mdns-device.' + name})});
      status('removed ' + mac + ' from whitelist (candidate)');
      await refreshPendingBadge();
      await loadMdnsInventory();
    } catch(e) { status(e.message, 'bad'); }
    return;
  }
  // Whitelisting leaks the device across areas: require explicit consent.
  openMdnsWhitelistDialog(mac, name, dev);
}

function openMdnsWhitelistDialog(mac, name, dev) {
  // Build the dialog: area checkboxes (observed VLANs pre-checked), area
  // picker collapses when the campus has many areas.
  const backdrop = mk('div', { class: 'modal-backdrop', id: 'mdns-dialog-backdrop' });
  const box = mk('div', { class: 'modal-box' });
  box.appendChild(mk('h2', null, 'Whitelist ' + mac));
  box.appendChild(mk('p', { class: 'muted' },
    'Clients in every checked area will be able to look this device up. ' +
    'Uncheck what should not see it. This entry is for VLAN ' +
    (dev && dev.vlan != null ? dev.vlan : '?') +
    '; the same device on another VLAN gets its own separate entry.'));
  const servicesText = (dev ? mdnsServiceList(dev) : []).join(', ') || '(no services announced yet)';
  box.appendChild(mk('p', null, mk('b', null, 'Services: '), servicesText));

  const areaBox = mk('div', { class: 'mdns-area-picker', id: 'mdns-dialog-areas' });
  if (areas.length > 8) areaBox.classList.add('mdns-area-picker-collapsible');
  const seenVlans = new Set(dev && dev.vlan != null ? [dev.vlan] : []);
  // Global escape hatch: no lookup areas at all. The fleet publishes the
  // entry to every AP; the warning is the consent.
  const globalLabel = mk('label', { class: 'mdns-area-row mdns-global-row' });
  const globalCb = mk('input', { type: 'checkbox', id: 'mdns-dialog-global' });
  globalCb.addEventListener('change', () => {
    const warn = document.getElementById('mdns-dialog-global-warning');
    if (warn) warn.textContent = globalCb.checked
      ? 'Global: every client on this campus can look this device up.'
      : '';
  });
  globalLabel.appendChild(globalCb);
  globalLabel.appendChild(document.createTextNode('All areas (global)'));
  areaBox.appendChild(globalLabel);
  areaBox.appendChild(mk('div', { class: 'muted', id: 'mdns-dialog-global-warning' }));
  for (const a of areas) {
    const label = mk('label', { class: 'mdns-area-row' });
    const cb = mk('input', { type: 'checkbox', 'data-area': a.name });
    // Pre-check areas whose clients share a VLAN with the device — the
    // default that just works for a device plugged in nearby.
    if (areasOverlapVlan(a, seenVlans)) cb.checked = true;
    label.appendChild(cb);
    label.appendChild(document.createTextNode(a.name + (a.description ? ' — ' + a.description : '')));
    areaBox.appendChild(label);
  }
  box.appendChild(mk('h3', null, 'Lookup areas'));
  box.appendChild(areaBox);

  const err = mk('div', { class: 'login-error' });
  box.appendChild(err);

  const btnRow = mk('div', { class: 'mdns-dialog-buttons' });
  btnRow.appendChild(mk('button', {
    class: 'primary',
    'data-action': 'mdns-whitelist-confirm',
    'data-mac': mac, 'data-name': name,
    'data-vlan': dev && dev.vlan != null ? dev.vlan : '',
  }, 'Whitelist'));
  btnRow.appendChild(mk('button', { 'data-action': 'mdns-dialog-cancel' }, 'Cancel'));
  box.appendChild(btnRow);

  backdrop.appendChild(box);
  backdrop.addEventListener('click', ev => { if (ev.target === backdrop) backdrop.remove(); });
  document.body.appendChild(backdrop);
}

// True when an area's APs serve any of the given VLANs. The mapping comes
// from the fleet: an AP's fleet record (fleet_aps) exposes the AP's own
// declared VLAN ("vlan" in the ap block — the SSID default), and the AP's
// area column is the area it belongs to. Pre-checked areas in the
// whitelist dialog are exactly these overlaps — the default that just
// works for a device plugged in nearby.
function areasOverlapVlan(area, seenVlans) {
  if (!seenVlans || !seenVlans.size) return false;
  for (const ap of (typeof fleetAps !== 'undefined' ? fleetAps : [])) {
    if (ap.area === area.name && seenVlans.has(ap.vlan)) return true;
  }
  return false;
}

async function mdnsWhitelistConfirm(btn) {
  const mac = btn.dataset.mac, name = btn.dataset.name;
  const rowVlan = btn.dataset.vlan != null && btn.dataset.vlan !== '' ? Number(btn.dataset.vlan) : null;
  // Entries are isolated per (MAC, VLAN): match the row's own record.
  const dev = ((mdnsCache && mdnsCache.devices) || []).find(x => x.mac === mac &&
    (x.vlan == null ? rowVlan == null : Number(x.vlan) === rowVlan));
  const global = !!document.querySelector('#mdns-dialog-global:checked');
  const picked = [...document.querySelectorAll('#mdns-dialog-areas input[type=checkbox][data-area]:checked')]
    .map(cb => cb.dataset.area);
  const errEl = document.querySelector('#mdns-dialog-backdrop .login-error');
  if (!global && !picked.length) { errEl.textContent = 'Pick at least one area (or tick "All areas (global)").'; return; }
  if (!dev || !dev.services || !dev.services.length) {
    errEl.textContent = 'This device has announced no services yet — nothing to allow. Whitelist it later once it announces.';
    return;
  }
  try {
    await api('/v1/ui/config/set', {method:'POST', body: JSON.stringify({path: 'mdns-device.' + name + '.mac', value: mac})});
    // Global = no lookup-area lines at all; the fleet publishes the entry
    // to every AP. Otherwise stage exactly the picked areas.
    for (const a of picked) {
      await api('/v1/ui/config/set', {method:'POST', body: JSON.stringify({path: 'mdns-device.' + name + '.lookup-area', value: a})});
    }
    // The entry is bound to the row's VLAN: mDNS is a single-VLAN L2
    // protocol, and the same MAC on another VLAN gets its own entry.
    if (dev && dev.vlan != null) {
      await api('/v1/ui/config/set', {method:'POST', body: JSON.stringify({path: 'mdns-device.' + name + '.vlan', value: String(dev.vlan)})});
    }
    for (const s of dev.services) {
      await api('/v1/ui/config/set', {method:'POST', body: JSON.stringify({path: 'mdns-device.' + name + '.service', value: s.service})});
    }
    document.getElementById('mdns-dialog-backdrop')?.remove();
    status(global ? 'whitelisted ' + mac + ' globally (candidate)'
                  : 'whitelisted ' + mac + ' in ' + picked.join(', ') + ' (candidate)');
    await refreshPendingBadge();
    await loadMdnsInventory();
  } catch(e) { errEl.textContent = e.message; }
}

function mdnsServiceList(dev) {
  return (dev.services || []).map(s => {
    const instances = (s.instances || []).slice(0, 2).join(', ');
    return s.service + (instances ? ' (' + instances + ')' : '');
  });
}

function drawMdnsInventory(d) {
  const note = $('mdns-note');
  const devices = d.devices || [];
  if (note) note.textContent = devices.length ? (devices.length + ' device(s)') : 'no mDNS devices observed';
  // Populate the area filter once from the fleet areas (renderAreaControls
  // maintains the same list on the floorplan tab; here only when empty).
  const areaSel = $('mdns-area-filter');
  if (areaSel && areaSel.options.length <= 1 && areas.length) {
    areaSel.appendChild(mk('option', { value: 'none' }, '(no area)'));
    areas.forEach(a => areaSel.appendChild(mk('option', { value: a.name }, a.name)));
  }
  const rows = devices.map(dev => {
    const approved = dev.approved;
    const badge = mk('span', { class: approved ? 'ok' : 'bad' }, approved ? 'approved' : 'unapproved');
    const devName = dev.name || mdnsDeviceName(dev);
    const toggle = mk('button', {
      'data-action': 'mdns-toggle-approve',
      'data-mac': dev.mac,
      'data-vlan': dev.vlan,
      'data-name': devName,
      'data-approved': approved ? '1' : '0',
      title: approved ? 'Remove the whitelist entry' : 'Whitelist: pick lookup areas in the dialog',
    }, approved ? 'Remove' : 'Whitelist');
    // Collapsed summary of lookup areas — expandable to the full picker, so
    // a large campus with hundreds of areas stays one click per row. A
    // search field filters the list before the checkboxes.
    const lookup = mk('details', { class: 'mdns-lookup-details' },
      mk('summary', null,
        (dev.lookup_areas && dev.lookup_areas.length)
          ? dev.lookup_areas.join(', ')
          : (approved ? '(all areas — global)' : '(none)')));
    const search = mk('input', {
      type: 'search',
      class: 'mdns-area-search',
      placeholder: 'filter areas…',
      'aria-label': 'Filter lookup areas for ' + devName,
      'data-mac': dev.mac,
    });
    const picker = mk('div', { class: 'mdns-area-picker mdns-row-picker' });
    for (const a of areas) {
      const label = mk('label', { class: 'mdns-area-row', 'data-name': a.name });
      const cb = mk('input', {
        type: 'checkbox',
        'data-area': a.name,
        'data-mac': dev.mac,
        'data-name': devName,
        'data-action': 'mdns-area-toggle',
      });
      if ((dev.lookup_areas || []).includes(a.name)) cb.checked = true;
      if (!approved) cb.disabled = true;
      label.appendChild(cb);
      label.appendChild(document.createTextNode(a.name));
      picker.appendChild(label);
    }
    lookup.appendChild(search);
    lookup.appendChild(picker);
    return [
      dev.mac, dev.ip || '-', fmtVlan(dev.vlan), dev.area || '-', badge, lookup, toggle,
      mdnsServiceList(dev).join(', ') || '-',
      dev.last_seen_ms ? new Date(dev.last_seen_ms).toISOString() : '-',
    ];
  });
  table($('mdns-table'),
    ['MAC','IP','VLAN','Seen at','Whitelist','Lookup areas','Action','Services','Last seen'],
    rows,
    null,
    { sortable: true, defaultSort: 0, maxRows: ROW_CAP });
}

// Toggle one lookup area for one device: add or remove it in the candidate
// fleet config. The device entry must exist (whitelist first).
async function mdnsAreaToggle(cb) {
  const mac = cb.dataset.mac, name = cb.dataset.name, area = cb.dataset.area;
  const on = cb.checked;
  // Unchecking the last lookup area widens the entry to global (visible
  // campus-wide) — that is a consent decision, so ask first.
  if (!on) {
    const left = document.querySelectorAll(
      'input[data-action="mdns-area-toggle"][data-mac="' + CSS.escape(mac) + '"]:checked').length;
    if (!left && !window.confirm('No lookup areas left for ' + mac +
        ' — the entry becomes global (visible campus-wide). Continue?')) {
      cb.checked = true;
      return;
    }
  }
  try {
    if (on) {
      await api('/v1/ui/config/set', {method:'POST', body: JSON.stringify({path: 'mdns-device.' + name + '.lookup-area', value: area})});
    } else {
      await api('/v1/ui/config/delete', {method:'POST', body: JSON.stringify({path: 'mdns-device.' + name + '.lookup-area.' + area})});
    }
    status((on ? 'added ' : 'removed ') + area + ' for ' + mac + ' (candidate)');
    await refreshPendingBadge();
    await loadMdnsInventory();
  } catch(e) { status(e.message, 'bad'); }
}

// Deterministic device name for the whitelist key: derived from the MAC
// plus the observation VLAN — the same MAC on two VLANs is two separate
// mDNS identities with fully isolated entries (areas, services).
function mdnsDeviceName(dev) {
  return 'mdns-' + String(dev.mac || '').toLowerCase().replace(/:/g, '-') +
    (dev && dev.vlan != null ? '-v' + dev.vlan : '');
}

async function setClientsMode(mode, opts={}) {
  clientsMode = mode;
  try { sessionStorage.setItem('wt-clients-mode', mode); } catch(e) {}
  document.querySelectorAll('[data-action="clients-mode"]').forEach(b => b.classList.toggle('active', b.dataset.mode === mode));
  drawClients();
  if (opts.fresh || !clientsCache[mode]) await loadClientsView();
}

function historyQuery() { const t = clientsFilter.trim(); return t.length >= 3 ? t : ''; }

// Fetch the rows for the current mode+filter and hand them to drawClients.
// Server-side search (both modes) keeps lookups working in fleets far larger
// than the caches; results for a filter never overwrite the base cache.
async function loadClientsView() {
  const mode = clientsMode, q = historyQuery();
  const seq = ++clientsSeq;
  if (!q && clientsCache[mode]) { drawClients(); return; }
  try {
    $('clients-note').textContent = 'loading…';
    let data, total;
    if (mode === 'active') {
      const d = await api('/v1/ui/overview' + (q ? '?q=' + encodeURIComponent(q) : ''));
      vlanNames = d.vlan_names || vlanNames;
      data = d.users || [];
      total = d.clients_total ?? data.length;
    } else {
      const d = await api('/v1/ui/sta-history?range=86400' + (q ? '&q=' + encodeURIComponent(q) : ''));
      vlanNames = d.vlan_names || vlanNames;
      data = d.stations || [];
      total = data.length;
      if (!data.length && d.telemetry_error && seq === clientsSeq) { $('clients-note').textContent = d.telemetry_error; return; }
    }
    if (seq !== clientsSeq || mode !== clientsMode) return;
    if (!q) {
      clientsCache[mode] = data;
      if (mode === 'active') clientsTotal.active = total;
    }
    drawClients(data, total, q);
  } catch(e) {
    if (seq === clientsSeq && mode === clientsMode) $('clients-note').textContent = e.message;
  }
}

function drawClients(data, total, q) {
  const active = clientsMode === 'active';
  if (data === undefined) {
    if (clientsCache[clientsMode] === undefined) { $('clients-note').textContent = 'loading…'; return; }
    data = clientsCache[clientsMode] || [];
    total = active ? (clientsTotal.active ?? data.length) : data.length;
    q = '';
  }
  const cols = active
    ? ['STA','User','Vendor','Device','Outer identity','SSID','Band / Ch','VLAN','IPv4','IPv6','AP','Owner','Last seen']
    : ['STA','User','Outer identity','Last seen'];
  let rows = active
    ? data.map(u => [u.mac, u.user||'-', u.vendor||'-', fmtDevice(u), u.outer_identity||'-', u.ssid||'-', fmtBandChan(u.band,u.channel,u.channel_width_mhz), fmtVlan(u.vlan), u.ipv4||'-', u.ipv6||'-', u.ap||'-', u.owner||'-', u.last_seen_ms?new Date(u.last_seen_ms).toISOString():'-'])
    : data.map(s => [s.mac, s.user||'-', s.outer_identity||'-', s.last_seen_ms?new Date(s.last_seen_ms).toISOString():'-']);
  const needle = clientsFilter.trim().toLowerCase();
  if (needle && needle.length < 3) rows = rows.filter(r => r.some(c => String(c).toLowerCase().includes(needle)));
  table($('clients-table'), cols, rows, (i, row) => {
    if (active) gotoSta(row[0]);
    else gotoSta(row[0], '86400');
  }, {sortable:true, defaultSort: active ? 1 : 3, maxRows: ROW_CAP});
  let note = '';
  if (!data.length) {
    note = active ? (q ? 'no clients match' : 'no clients connected') : 'no clients seen in the past 24 hours';
  } else if (rows.length > ROW_CAP) {
    note = 'showing first ' + ROW_CAP + ' of ' + rows.length + ' — filter to narrow down';
  } else if (needle && total > rows.length) {
    note = rows.length + ' match' + (rows.length === 1 ? '' : 'es') + ' (searched ' + total + ')';
  } else if (needle) {
    note = rows.length + ' match' + (rows.length === 1 ? '' : 'es');
  } else if (total > data.length) {
    note = 'showing ' + data.length + ' most recent of ' + total + ' — filter to narrow down';
  }
  $('clients-note').textContent = note;
}

function gotoSta(mac, range) {
  if (range) { $('sta-range').value = range; persistUiState(); }
  goto('/clients/' + encodeURIComponent(mac));
}
async function renderSta(mac) {
  activeSta = mac;
  showTab('clients');
  $('sta-detail').classList.remove('hidden');
  $('sta-title').textContent = 'STA ' + mac;
  $('sta-summary').replaceChildren(mk('span', { class: 'muted' }, 'Loading…'));
  $('sta-timeline').replaceChildren();
  $('sta-timings').replaceChildren();
  $('sta-fingerprints').replaceChildren();
  $('sta-cards').replaceChildren();
  try {
    const range = $('sta-range') ? ($('sta-range').value || 21600) : 21600;
    const d = await api('/v1/ui/sta/' + encodeURIComponent(mac) + '?range=' + encodeURIComponent(range) + '&limit=5000');
    const u = d.user || {};
    activeStaBlacklisted = !!(d.blacklisted || u.blacklisted);
    const blBtn = $('sta-blacklist-btn');
    if (blBtn) {
      blBtn.textContent = activeStaBlacklisted ? 'Unblacklist' : 'Blacklist';
      blBtn.classList.toggle('danger', activeStaBlacklisted);
    }
    // Same human-readable fields as `wavetail show clients sta`; the full
    // timeline is drawn as SVG in its own panel and timings/fingerprints
    // use compact tables.
    renderKeyValueTable($('sta-summary'), staDetailRows(d, u));
    renderStaTimeline($('sta-timeline'), u);
    const timings = staTimings(u);
    const timingsPanel = $('sta-timings').parentElement;
    if (timings.length) {
      timingsPanel.classList.remove('hidden');
      renderKeyValueTable($('sta-timings'), timings);
    } else {
      timingsPanel.classList.add('hidden');
    }
    const fps = staFingerprints(u);
    const fpsPanel = $('sta-fingerprints').parentElement;
    if (fps.length) {
      fpsPanel.classList.remove('hidden');
      renderKeyValueTable($('sta-fingerprints'), fps);
    } else {
      fpsPanel.classList.add('hidden');
    }

    const telemetry = d.telemetry || [];
    const latestByMetric = {};
    for (const t of telemetry) latestByMetric[t.metric] = t;
    const latest = name => latestByMetric[name];
    const pts = d.goodput || [];
    const lastWith = key => { for (let i = pts.length - 1; i >= 0; i--) if (pts[i][key] != null) return pts[i][key]; return null; };
    const fmtBps = b => b == null ? '-' : (b >= 1e9 ? (b/1e9).toFixed(2)+' Gbit/s' : b >= 1e6 ? (b/1e6).toFixed(2)+' Mbit/s' : b >= 1e3 ? (b/1e3).toFixed(1)+' kbit/s' : b.toFixed(0)+' bit/s');
    const sig = lastWith('signal_dbm') ?? (latest('wlan_station_signal_dbm')?.value ?? null);
    const expected = lastWith('expected_bps') ?? (latest('wlan_station_expected_throughput')?.value ?? null);
    const rx = lastWith('rx_bps');
    const tx = lastWith('tx_bps');
    const retries = lastWith('tx_retries') ?? latest('wlan_station_tx_retries')?.value ?? null;
    const failed = lastWith('tx_failed') ?? latest('wlan_station_tx_failed')?.value ?? null;
    const connected = latest('wlan_station_connected_time_s')?.value ?? null;
    const ge = d.goodput_estimate || {};
    $('sta-cards').replaceChildren(...cardNodes([
      ['Signal', sig != null ? sig.toFixed(1) + ' dBm' : '-'],
      ['Driver expected throughput', fmtBps(expected)],
      ['Estimated downlink goodput', fmtBps(ge.estimated_downlink_bps)],
      ['Estimated uplink goodput', fmtBps(ge.estimated_uplink_bps)],
      ['PHY downlink rate', fmtBps(ge.phy_downlink_bps)],
      ['PHY uplink rate', fmtBps(ge.phy_uplink_bps)],
      ['Airtime utilization', ge.airtime_utilization_pct != null ? ge.airtime_utilization_pct.toFixed(1) + '%' : 'n/a'],
      ['Available airtime', ge.available_airtime_pct != null ? ge.available_airtime_pct.toFixed(1) + '%' : '-'],
      ['Active clients on radio', ge.active_clients_on_radio ?? '-'],
      ['Measured uplink (counter)', fmtBps(rx)], ['Measured downlink (counter)', fmtBps(tx)],
      ['TX retries (total)', retries ?? '-'], ['TX failed (total)', failed ?? '-'],
      ['TX packets (total)', latest('wlan_station_tx_packets')?.value ?? '-'], ['RX packets (total)', latest('wlan_station_rx_packets')?.value ?? '-'],
      ['TX bytes (total)', latest('wlan_station_tx_bytes')?.value ?? '-'], ['RX bytes (total)', latest('wlan_station_rx_bytes')?.value ?? '-'],
      ['Connected time', connected != null ? connected.toFixed(0) + ' s' : '-'],
      ['Telemetry samples', telemetry.length], ['Logs', (d.logs || []).length],
    ]));

    const fmtBpsAxis = v => { const a = Math.abs(v); const sg = v < 0 ? '-' : ''; return sg + (a >= 1e9 ? (a/1e9).toFixed(1)+' Gbit/s' : a >= 1e6 ? (a/1e6).toFixed(1)+' Mbit/s' : a >= 1e3 ? (a/1e3).toFixed(1)+' kbit/s' : a.toFixed(0)+' bit/s'); };
    lineChartMulti($('sta-chart-goodput'), [
      {label:'Uplink estimate (AP RX)', color:'#0b6bcb', points: pts.filter(p => p.estimated_up_bps != null).map(p => ({t_ms:p.ts_ms, value:p.estimated_up_bps}))},
      {label:'Downlink estimate (AP TX, negative)', color:'#1a7f37', points: pts.filter(p => p.estimated_down_bps != null).map(p => ({t_ms:p.ts_ms, value:-p.estimated_down_bps}))},
    ], fmtBpsAxis);
    lineChartMulti($('sta-chart-signal'), [
      {label:'signal', color:'#0b6bcb', points: pts.filter(p => p.signal_dbm != null).map(p => ({t_ms:p.ts_ms, value:p.signal_dbm}))},
    ], v => v.toFixed(0) + ' dBm', false);

    const seriesFor = names => names.map(([name, label, color]) => ({
      label, color, points: telemetry.filter(t => t.metric === name).map(t => ({t_ms:t.ts_ms, value:t.value}))
    }));
    const fmtRateAxis = v => { const a=Math.abs(v); return a>=1e9?(a/1e9).toFixed(1)+'G':a>=1e6?(a/1e6).toFixed(1)+'M':a>=1e3?(a/1e3).toFixed(1)+'k':a.toFixed(0); };
    lineChartMulti($('sta-chart-rates'), seriesFor([
      ['wlan_station_tx_bitrate', 'TX rate', '#0b6bcb'],
      ['wlan_station_rx_bitrate', 'RX rate', '#1a7f37'],
    ]), fmtRateAxis);
    // Counters → rates (the rate() view): deltas are precomputed per bucket
    // in build_goodput_series. Airtime ms/s ÷ 10 = percent of wall clock.
    const rateSeries = fields => fields.map(([key, label, color]) => ({
      label, color,
      points: pts.filter(p => p[key] != null).map(p => ({t_ms:p.ts_ms, value:p[key]})),
    }));
    const fmtPctAxis = v => v.toFixed(0) + ' %';
    lineChartMulti($('sta-chart-airtime'), rateSeries([
      ['tx_airtime_pct', 'TX airtime', '#0b6bcb'],
      ['rx_airtime_pct', 'RX airtime', '#1a7f37'],
    ]), fmtPctAxis);
    const fmtPsAxis = v => v >= 100 ? v.toFixed(0) + '/s' : v.toFixed(1) + '/s';
    lineChartMulti($('sta-chart-retries'), rateSeries([
      ['tx_retries_ps', 'TX retries', '#d98b00'],
      ['tx_failed_ps', 'TX failed', '#c62828'],
    ]), fmtPsAxis);
    lineChartMulti($('sta-chart-packets'), rateSeries([
      ['tx_pps', 'TX packets', '#0b6bcb'],
      ['rx_pps', 'RX packets', '#1a7f37'],
    ]), fmtPsAxis);
    const latestRows = Object.values(latestByMetric).sort((a, b) => String(a.metric).localeCompare(String(b.metric)));
    if (latestRows.length) {
      table($('sta-telemetry'), ['metric', 'latest value', 'time', 'samples'], latestRows.map(t => [
        t.metric, typeof t.value === 'number' ? (Math.abs(t.value) >= 1000 ? t.value.toFixed(0) : t.value.toFixed(2)) : t.value,
        new Date(t.ts_ms).toISOString(), telemetry.filter(x => x.metric === t.metric).length
      ]));
    } else {
      $('sta-telemetry').replaceChildren(mk('div', { class: 'muted' }, 'No telemetry samples in selected range.'));
    }
    const logs = d.logs || [];
    if (logs.length) {
      table($('sta-logs'), ['time', 'host', 'event', 'ifname', 'message', 'attributes'], logs.map(l => [
        new Date(l.ts_ms).toISOString(), l.host, l.event, l.ifname, l.message, JSON.stringify(l.attributes || {})
      ]));
    } else {
      $('sta-logs').replaceChildren(mk('div', { class: 'muted' }, 'No logs in selected range.'));
    }
  } catch(e) { $('sta-summary').replaceChildren(mk('span', { class: 'bad' }, e.message)); }
}

async function loadFloorClients() {
  const sel = $('fp-locate-client');
  if (!sel) return;
  try {
    const d = await api('/v1/ui/overview');
    const users = d.users || [];
    const prev = sel.value || activeSta || '';
    sel.replaceChildren();
    if (!users.length) {
      sel.appendChild(mk('option', { value: '' }, '(no active clients)'));
      return;
    }
    for (const u of users) {
      const label = [u.mac, u.user || '', u.ssid || '', u.ap || ''].filter(Boolean).join(' · ');
      sel.appendChild(mk('option', { value: u.mac }, label));
    }
    if (prev && users.some(u => u.mac === prev)) sel.value = prev;
    else sel.value = users[0].mac;
  } catch (e) {
    sel.replaceChildren(mk('option', { value: '' }, '(clients unavailable)'));
  }
}

function renderFloorList() {
  if (floors.length) {
    $('floors-list').replaceChildren(...floors.map(f =>
      mk('button', { 'data-action': 'select-floor', 'data-floor': f.floor, class: f.floor === currentFloor ? 'active' : '' }, f.floor + ' ' + (f.name || ''))));
  } else {
    $('floors-list').replaceChildren(mk('span', { class: 'muted' }, 'No floors yet.'));
  }
}
async function loadFloorData() {
  try {
    const [fl, wp, mat, ap] = await Promise.all([api('/v1/ui/floorplans'), api('/v1/ui/wall-profiles'), api('/v1/ui/materials'), api('/v1/ui/rf/aps')]);
    floors = fl.floorplans || []; profiles = wp.profiles || []; materials = mat.materials || [];
    apInputs = ap.aps || []; fleetAps = ap.fleet_aps || []; plannedAps = ap.planned_aps || []; plannedGroups = ap.groups || []; areas = ap.areas || [];
    // Merge the standalone areas list (name/description only) into the same
    // shape the floorplan tab uses, so pickers work before any AP is assigned.
    try {
      const ar = await api('/v1/ui/areas');
      const known = new Map(areas.map(a => [a.name, a]));
      for (const a of (ar.areas || [])) {
        if (!known.has(a.name)) known.set(a.name, { name: a.name, description: a.description || null });
      }
      areas = [...known.values()].sort((x, y) => x.name.localeCompare(y.name));
    } catch(e) { /* non-fatal: floorplan-driven areas still work */ }
    renderAreaControls();
    renderFloorList();
    loadFloorClients();
    const groupSel = $('fp-plan-group');
    if (groupSel) {
      const prevG = groupSel.value;
      if (plannedGroups.length) groupSel.replaceChildren(...plannedGroups.map(g => mk('option', { value: g }, g)));
      else groupSel.replaceChildren(mk('option', { value: '' }, '(no groups)'));
      if (prevG && plannedGroups.includes(prevG)) groupSel.value = prevG;
    }
    const defOpt = mk('option', { value: '' }, '(use default attenuation)');
    $('fp-default-profile').replaceChildren(defOpt, ...profiles.map(p => mk('option', { value: p.name }, p.name)));
    $('wp-select').replaceChildren(...profiles.map(p => mk('option', { value: p.name }, p.name)));
    $('mat-list').replaceChildren(...materials.map(m => {
      if (m.permittivity_a != null) {
        return mk('div', { class: 'mono' }, m.id + ': ITU εr=' + m.permittivity_a + '·f^' + m.permittivity_b + ' σ=' + m.conductivity_c + '·f^' + m.conductivity_d + ' S/m');
      }
      return mk('div', { class: 'mono' }, m.id + ': n=' + (m.refractive_index ?? '-') + ' α=' + (m.absorption_coefficient_np_per_m ?? '-') + ' Np/m σ=' + m.conductivity_s_per_m);
    }));
    const prevAp = $('fp-ap-select') ? $('fp-ap-select').value : '';
    const plannedNames = new Set(plannedAps.map(a => a.name));
    const apNames = [...new Set([
      ...fleetAps.map(a => a.name || a),
      ...plannedAps.map(a => a.name),
      ...apInputs.map(a => a.ap),
    ])].filter(Boolean);
    if (apNames.length) $('fp-ap-select').replaceChildren(...apNames.map(a =>
      mk('option', { value: a }, a + (plannedNames.has(a) ? ' (planned)' : ''))));
    else $('fp-ap-select').replaceChildren(mk('option', { value: '' }, '(no APs in fleet)'));
    if (prevAp && apNames.includes(prevAp)) $('fp-ap-select').value = prevAp;
    refreshRfApOptions();
    updateFpStepUi();
    if (currentFloor && floors.find(f=>f.floor===currentFloor)) await selectFloor(currentFloor);
    else if (floors.length) await selectFloor(floors[0].floor);
    else drawFloor();
    if (profiles.length && !currentWallProfile) { currentWallProfile = profiles[0].name; $('wp-select').value = currentWallProfile; loadProfileEditor(); }
  } catch(e) { status(e.message,'bad'); }
}

// The selected floor lives in the hash (#/floorplan/<id>) so refresh — and
// the floors list — restore it. Written via replaceState: selection changes
// should not pollute Back/Forward history.
function reflectFloorInHash(id) {
  if (!id) return;
  const target = '#/floorplan/' + encodeURIComponent(id);
  if (location.hash === target) return;
  history.replaceState(null, '', target);
}

function gotoFloor(id) { goto('/floorplan/' + encodeURIComponent(id)); }

async function selectFloor(id) {
  const changed = currentFloor !== id;
  if (changed) { selectedWallId = null; selectedAp = null; selectedAreaName = null; areaDraft = []; areaDrawMode = false; probePos = null; placeApMode = false; probeMode = false; moveApMode = false; dragTarget = null; stopSimAnimation(); stopWaveAnimation(); stopFpVerifyPoll(); fpCalOutcome = null; setFpProgress('No verification running.', 0); const cr = $('fp-cal-result'); if (cr) cr.replaceChildren(); updateModeButtons(); }
  currentFloor = id;
  reflectFloorInHash(id);
  document.querySelectorAll('#floors-list button').forEach(b => b.classList.toggle('active', b.dataset.floor === id));
  refreshRfApOptions();
  if (simData && simData.floor !== id) {
    stopSimAnimation(); stopWaveAnimation();
    simData = null;
    $('rf-legend').classList.add('hidden');
    $('rf-summary').textContent = '';
  }
  try {
    const fp = await api('/v1/ui/floorplans/'+encodeURIComponent(id));
    $('fp-floor').value = fp.floor; $('fp-name').value = fp.name||''; $('fp-width').value = fp.width_mm; $('fp-height').value = fp.height_mm;
    $('fp-flooratt').value = fp.floor_attenuation_db;
    $('fp-default-profile').value = fp.default_wall_profile||''; $('fp-default-att').value = fp.default_wall_attenuation_db;
    $('fp-title').textContent = '— floor '+fp.floor+' (length '+fp.width_mm+' mm × width '+fp.height_mm+' mm)';
    if (selectedWallId && !(fp.walls || []).some(w => w.id === selectedWallId)) selectedWallId = null;
    if (selectedAp && !(fp.ap_placements || []).some(p => p.ap === selectedAp)) selectedAp = null;
    if (selectedAreaName && !areaPolygonFor(fp, selectedAreaName)) selectedAreaName = null;
    renderWallInspector(fp);
    renderApInspector(fp);
    renderAreaInspector(fp);
    refreshAreaPolygonSelect();
    updateFpStepUi();
    drawFloor(fp);
    refreshPendingBadge();
  } catch(e) { status(e.message,'bad'); }
}

async function saveFloor() {
  const id = $('fp-floor').value.trim(); if (!id) return status('floor id required','bad');
  const body = {name:$('fp-name').value, width_mm:+$('fp-width').value, height_mm:+$('fp-height').value, floor_attenuation_db:+$('fp-flooratt').value};
  try { await api('/v1/ui/floorplans/'+encodeURIComponent(id), {method:'POST', body:JSON.stringify(body)}); currentFloor=id; await loadFloorData(); refreshPendingBadge(); status('floor saved'); }
  catch(e) { status(e.message,'bad'); }
}
async function saveFloorSettings() {
  if (!currentFloor) return status('select a floor first','bad');
  const body = {default_wall_profile:$('fp-default-profile').value||null, default_wall_attenuation_db:+$('fp-default-att').value, floor_attenuation_db:+$('fp-flooratt').value};
  try { await api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor), {method:'POST', body:JSON.stringify(body)}); await selectFloor(currentFloor); refreshPendingBadge(); status('settings saved'); }
  catch(e) { status(e.message,'bad'); }
}

let pendingImport = null;
let fpEditMode = false;
let fpStep = 'import';
let measureMode = false, measurePts = [], drawWallMode = false, wallPts = [];
let areaDrawMode = false, areaDraft = [], selectedAreaName = null;
let dragTarget = null; // {kind:'ap'|'vertex'|'wall', ...}
let fpCalOutcome = null;
let fpVerifyTimer = null;
let fpVerifySeq = 0;
function updateFpStepUi() {
  document.querySelectorAll('.fp-step-btn').forEach(b => {
    const active = b.dataset.fpStep === fpStep;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  document.querySelectorAll('.fp-step-panel').forEach(p => {
    p.classList.toggle('hidden', !fpEditMode || p.dataset.fpStep !== fpStep);
  });
  document.querySelectorAll('.fp-inspector').forEach(p => {
    let show;
    if (fpEditMode) {
      show = p.dataset.fpStep === fpStep ||
        (fpStep === 'simulate' && p.dataset.fpStep === 'aps');
    } else {
      show = (p.dataset.fpStep === 'walls' && !!selectedWallId)
        || (p.dataset.fpStep === 'areas' && !!selectedAreaName)
        || (p.dataset.fpStep === 'aps' && !!selectedAp);
    }
    p.classList.toggle('hidden', !show);
  });
}
function focusFpStep(step) {
  if (!fpEditMode || fpStep === step) return;
  fpStep = step;
  const note = $('fp-mode-note');
  if (note) note.textContent = 'Editing · ' + fpStepLabel(fpStep);
  updateFpStepUi();
  updateModeButtons();
  updateFpHint();
}
function fpStepLabel(step) {
  switch (step) {
    case 'import': return 'Import & align floorplan';
    case 'walls': return 'Model walls';
    case 'aps': return 'Place access points';
    case 'simulate': return 'Simulate / RF / verify';
    case 'areas': return 'Define areas';
    default: return 'Edit floorplan';
  }
}
function setFpStep(step) {
  if (!fpEditMode || !['import', 'walls', 'aps', 'simulate', 'areas'].includes(step)) return;
  fpStep = step;
  measureMode = false; measurePts = []; drawWallMode = false; wallPts = [];
  areaDrawMode = false; areaDraft = []; placeApMode = false; moveApMode = false;
  probeMode = false; dragTarget = null;
  const note = $('fp-mode-note');
  if (note) note.textContent = 'Editing · ' + fpStepLabel(fpStep);
  updateFpStepUi();
  updateModeButtons();
  updateFpHint();
  if (currentFloor) {
    const fp = floors.find(f => f.floor === currentFloor);
    if (fp) { drawFloor(fp); renderWallInspector(fp); renderApInspector(fp); renderAreaInspector(fp); }
  }
}
function setFpProgress(label, pct, cls) {
  const lbl = $('fp-verify-progress-label');
  const pctEl = $('fp-verify-progress-pct');
  const fill = $('fp-verify-progress-fill');
  const p = Math.max(0, Math.min(100, Number(pct) || 0));
  if (lbl) lbl.textContent = label;
  if (pctEl) pctEl.textContent = Math.round(p) + '%';
  if (fill) {
    fill.style.width = p.toFixed(1) + '%';
    fill.className = 'bar-fill' + (cls ? ' ' + cls : '');
  }
}
function stopFpVerifyPoll() {
  if (fpVerifyTimer) { clearTimeout(fpVerifyTimer); fpVerifyTimer = null; }
  fpVerifySeq++;
  const btn = $('fp-verify-stop-btn');
  if (btn) btn.classList.add('hidden');
}
function startFpVerifyPoll(fl) {
  stopFpVerifyPoll();
  const token = ++fpVerifySeq;
  const deadline = Date.now() + 30000;
  const stopBtn = $('fp-verify-stop-btn');
  if (stopBtn) stopBtn.classList.remove('hidden');
  const poll = async () => {
    if (token !== fpVerifySeq || currentFloor !== fl || !fpEditMode) return;
    try {
      const p = await api('/v1/ui/floorplans/' + encodeURIComponent(fl) + '/verify/progress');
      if (token !== fpVerifySeq) return;
      const totalPairs = Number(p.total_pairs || 0), obsPairs = Number(p.observed_pairs || 0);
      const totalAps = Number(p.total_aps || 0), obsAps = Number(p.observed_aps || 0);
      const obs = Number(p.observations || 0);
      const pct = totalPairs > 0 ? (100 * obsPairs / totalPairs) : (totalAps > 0 ? (100 * obsAps / totalAps) : 0);
      const done = totalPairs > 0 && obsPairs >= totalPairs;
      setFpProgress('Verify floor (all bands) ' + fl + ': ' + obsPairs + '/' + totalPairs + ' AP pairs observed, ' + obsAps + '/' + totalAps + ' APs reporting, ' + obs + ' bearing observation(s)', pct, done ? '' : 'warn');
      const msgEl = $('fp-verify-status');
      if (done || Date.now() >= deadline) {
        const msg = done
          ? 'Verify floor complete: ' + obsPairs + '/' + totalPairs + ' AP pairs reported, ' + obs + ' bearing observation(s). Run Calibrate floor to solve.'
          : 'Verify floor: ' + obsPairs + '/' + totalPairs + ' AP pairs reported, ' + obs + ' bearing observation(s). Stopped waiting; you can still run Calibrate floor.';
        if (msgEl) { msgEl.textContent = msg; msgEl.className = done ? 'ok' : 'warn'; }
        stopFpVerifyPoll();
        return;
      }
    } catch (e) {
      if (token !== fpVerifySeq) return;
      const msgEl = $('fp-verify-status');
      if (msgEl) { msgEl.textContent = 'Verify progress error: ' + e.message; msgEl.className = 'bad'; }
      stopFpVerifyPoll();
      return;
    }
    fpVerifyTimer = setTimeout(poll, 1000);
  };
  fpVerifyTimer = setTimeout(poll, 400);
}
function fmtDeg(v) {
  const n = Number(v) || 0;
  return (n >= 0 ? '+' : '') + n.toFixed(1) + '°';
}
function renderCalibrationOutcome(r, scope) {
  const root = $('fp-cal-result');
  if (!root) return;
  const conflicts = Array.isArray(r.conflicts) ? r.conflicts : [];
  const updated = Array.isArray(r.updated) ? r.updated : [];
  const skipped = Array.isArray(r.skipped) ? r.skipped : [];
  const scopeText = scope ? ' (' + scope + ')' : '';
  let summary, cls;
  if (r.solved) {
    summary = 'Calibration solved' + scopeText + ' for ' + updated.length + ' AP/band(s). Candidate config staged for review.';
    cls = 'ok';
  } else if (conflicts.length) {
    summary = 'Calibration NOT solved' + scopeText + ': ' + conflicts.length + ' conflict(s) block all calibration updates. Fix the mismatches below first — with conflicts any calibration is useless.';
    cls = 'bad';
  } else {
    summary = 'Calibration not solved' + scopeText + ': no AP/band had enough consistent bearing observations.';
    cls = 'warn';
  }
  const box = mk('div', { class: 'fp-result-box ' + cls }, mk('div', { class: cls }, summary));
  if (conflicts.length) {
    box.appendChild(mk('h4', null, 'Conflicts blocking calibration'));
    const table = mk('table', { class: 'fp-conflict-table' });
    table.appendChild(mk('thead', null, mk('tr', null,
      ['Kind', 'Observer AP', 'Band', 'Target AP', 'Expected', 'Observed', 'Why'].map(h => mk('th', null, h)))));
    const tbody = mk('tbody');
    conflicts.forEach(c => tbody.appendChild(mk('tr', null,
      mk('td', { class: 'fp-conflict-kind' }, c.kind || 'conflict'),
      mk('td', null, c.ap || '-'),
      mk('td', null, c.band || '-'),
      mk('td', null, c.target_ap || c.target || '-'),
      mk('td', null, c.expected || '-'),
      mk('td', null, c.observed || '-'),
      mk('td', null, c.detail || ''))));
    table.appendChild(tbody);
    box.appendChild(table);
  }
  if (updated.length) {
    box.appendChild(mk('h4', null, 'Bearing calibration updates'));
    const table = mk('table');
    table.appendChild(mk('thead', null, mk('tr', null,
      ['AP', 'Band', 'Spacing mm', 'Phase offset old → new', 'Bearing offset old → new', 'Residual RMS', 'Observations'].map(h => mk('th', null, h)))));
    const tbody = mk('tbody');
    updated.forEach(u => tbody.appendChild(mk('tr', null,
      mk('td', null, u.ap),
      mk('td', null, u.band),
      mk('td', null, Number(u.antenna_spacing_mm || 0).toFixed(1)),
      mk('td', null, Number(u.previous_phase_offset_deg || 0).toFixed(1) + '° → ' + Number(u.phase_offset_deg || 0).toFixed(1) + '° (' + fmtDeg(u.phase_delta_deg) + ')'),
      mk('td', null, Number(u.previous_bearing_offset_deg || 0).toFixed(1) + '° → ' + Number(u.bearing_offset_deg || 0).toFixed(1) + '° (' + fmtDeg(u.bearing_delta_deg) + ')'),
      mk('td', null, Number(u.residual_rms_deg || 0).toFixed(1) + '°'),
      mk('td', null, String(u.observations || 0)))));
    table.appendChild(tbody);
    box.appendChild(table);
  }
  if (skipped.length) {
    box.appendChild(mk('h4', null, 'Skipped AP/bands'));
    box.appendChild(mk('ul', null, ...skipped.map(x => mk('li', null, x))));
  }
  root.replaceChildren(box);
}
function updateModeButtons() {
  const pb = $('fp-place-ap-btn'); if (pb) pb.textContent = placeApMode ? 'Cancel placing' : 'Place AP on plan';
  const pr = $('fp-probe-btn'); if (pr) pr.textContent = probeMode ? 'Cancel probe' : 'Probe signal at point';
  const mb = document.querySelector('[data-action="move-ap-on-plan"]'); if (mb) mb.textContent = moveApMode ? 'Cancel moving' : 'Move on plan';
  const ab = $('fp-area-polygon-btn'); if (ab) ab.textContent = areaDrawMode ? 'Cancel drawing' : 'Draw boundary (click points, double-click to close)';
  const cs = $('fp-clear-sim-btn'); if (cs) cs.classList.toggle('hidden', !simData);
  const c = $('fp-canvas'); if (c) c.classList.toggle('fp-crosshair', !!(measureMode || drawWallMode || placeApMode || probeMode || moveApMode || areaDrawMode));
}
function updateFpHint(msg) {
  if (msg) { $('fp-hint').textContent = msg; return; }
  if (measureMode) $('fp-hint').textContent = 'Calibration: click two points on a known wall.';
  else if (drawWallMode) $('fp-hint').textContent = 'Draw wall: click start and end points.';
  else if (areaDrawMode) $('fp-hint').textContent = 'Area boundary: click vertices for '+(($('fp-area-polygon-select')||{}).value||'the selected area')+', double-click to close the polygon.';
  else if (placeApMode) $('fp-hint').textContent = 'Click the plan to place '+($('fp-ap-select').value || 'the selected AP')+'.';
  else if (moveApMode) $('fp-hint').textContent = 'Click the plan to move '+(selectedAp || 'the selected AP')+'.';
  else if (probeMode) $('fp-hint').textContent = 'Click the plan to probe predicted signal at that point.';
  else if (fpEditMode) {
    if (fpStep === 'import') $('fp-hint').textContent = 'Import and align the floorplan: set floor dimensions, import a plan, and calibrate scale with two known points.';
    else if (fpStep === 'walls') $('fp-hint').textContent = 'Model walls: draw walls and select a wall to edit its profile or attenuation.';
    else if (fpStep === 'aps') $('fp-hint').textContent = 'Place access points: select or create an AP, then drag it on the plan or use Move on plan.';
    else if (fpStep === 'simulate') $('fp-hint').textContent = 'Simulate coverage, plan RF, validate AP placement and calibrate CSI for the entire floor.';
    else $('fp-hint').textContent = 'Define areas: pick or create an area, then draw or drag its boundary vertices and assign APs inside.';
  }
  else $('fp-hint').textContent = 'Read-only view. Click a wall to inspect it; click Edit floorplan to modify.';
}
async function clearSimulation() {
  stopSimAnimation(); stopWaveAnimation();
  simData = null;
  $('rf-legend').classList.add('hidden');
  $('rf-summary').textContent = '';
  updateModeButtons();
  const fp = floors.find(f=>f.floor===currentFloor); if (fp) drawFloor(fp);
  status('simulation cleared');
}
function toggleFloorEdit() {
  fpEditMode = !fpEditMode;
  if (!fpEditMode) {
    measureMode = false; measurePts = []; drawWallMode = false; wallPts = [];
    placeApMode = false; probeMode = false; moveApMode = false;
    areaDrawMode = false; areaDraft = []; dragTarget = null;
  } else {
    fpStep = 'import';
  }
  document.querySelectorAll('.fp-edit-only').forEach(el => el.classList.toggle('hidden', !fpEditMode));
  const locateBox = $('fp-locate-box');
  if (locateBox) locateBox.classList.toggle('hidden', fpEditMode);
  $('fp-edit-btn').textContent = fpEditMode ? 'Done editing' : 'Edit floorplan';
  $('fp-mode-note').textContent = fpEditMode ? 'Editing · ' + fpStepLabel(fpStep) : 'Read-only view';
  updateFpStepUi();
  updateModeButtons();
  updateFpHint();
  if (currentFloor) selectFloor(currentFloor); else drawFloor();
}
function previewFloorSvg(f) {
  if (f.svg) {
    try {
      const doc = new DOMParser().parseFromString(f.svg, 'image/svg+xml');
      const root = doc.documentElement;
      if (root && root.tagName.toLowerCase() === 'svg') {
        const svg = document.importNode(root, true);
        svg.setAttribute('class', 'fp-preview-svg');
        svg.removeAttribute('width');
        svg.removeAttribute('height');
        return svg;
      }
    } catch (e) {}
  }
  const svg = svgEl('svg', { viewBox: '0 0 ' + f.width_m + ' ' + f.height_m, class: 'fp-preview-svg' });
  svg.appendChild(svgEl('rect', { x: 0, y: 0, width: f.width_m, height: f.height_m, fill: '#ffffff' }));
  const sw = Math.max(0.03, Math.min(f.width_m, f.height_m) / 600);
  for (const w of (f.walls || [])) {
    svg.appendChild(svgEl('line', { x1: w.start.x, y1: w.start.y, x2: w.end.x, y2: w.end.y, stroke: '#334e68', 'stroke-width': sw }));
  }
  return svg;
}
function b64FromBuffer(buf) {
  const bytes = new Uint8Array(buf); let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function toggleMeasure() { measureMode = !measureMode; measurePts = []; drawWallMode = false; wallPts = []; placeApMode = false; moveApMode = false; probeMode = false; areaDrawMode = false; areaDraft = []; dragTarget = null; updateModeButtons(); updateFpHint(); if (currentFloor) selectFloor(currentFloor); }
function toggleDrawWall() { drawWallMode = !drawWallMode; wallPts = []; measureMode = false; measurePts = []; placeApMode = false; moveApMode = false; probeMode = false; areaDrawMode = false; areaDraft = []; dragTarget = null; updateModeButtons(); updateFpHint(); if (currentFloor) selectFloor(currentFloor); }
function toggleAreaDraw() {
  areaDrawMode = !areaDrawMode;
  areaDraft = [];
  measureMode = false; measurePts = []; drawWallMode = false; wallPts = [];
  placeApMode = false; moveApMode = false; probeMode = false; dragTarget = null;
  updateModeButtons(); updateFpHint();
  const fp = floors.find(f=>f.floor===currentFloor); if (fp) { drawFloor(fp); renderAreaInspector(fp); }
}
function areaPolygonFor(fp, name) { return (fp.areas || []).find(a => a.area === name) || null; }
function areaAtCanvasPoint(fp, px, py, t) {
  // Topmost (last drawn) polygon whose filled region contains the point.
  const polys = fp.areas || [];
  for (let i = polys.length - 1; i >= 0; i--) {
    const poly = polys[i];
    if (pointInPolygonScreen(poly, px, py, t)) return poly;
  }
  return null;
}
function pointInPolygonScreen(poly, px, py, t) {
  const pts = poly.points || [];
  if (pts.length < 3) return false;
  let inside = false;
  let j = pts.length - 1;
  for (let i = 0; i < pts.length; i++) {
    const xi = t.pad + pts[i].x * t.scale, yi = t.pad + pts[i].y * t.scale;
    const xj = t.pad + pts[j].x * t.scale, yj = t.pad + pts[j].y * t.scale;
    if (((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / (yj - yi) + xi)) inside = !inside;
    j = i;
  }
  return inside;
}
function traceAreaPolygon(ctx, pts, tx, ty, close) {
  if (!pts.length) return;
  ctx.beginPath();
  ctx.moveTo(tx(pts[0].x), ty(pts[0].y));
  for (let i = 1; i < pts.length; i++) ctx.lineTo(tx(pts[i].x), ty(pts[i].y));
  if (close && pts.length > 2) ctx.closePath();
}
const AREA_FILL = 'rgba(244,119,33,0.16)';
const AREA_STROKE = '#f47721';
function drawAreaPolygons(ctx, fp, tx, ty, opts) {
  const draft = opts && opts.draft;
  const highlightAll = !!(opts && opts.highlight);
  for (const poly of (fp.areas || [])) {
    if (poly.points.length < 3) continue;
    const selected = selectedAreaName === poly.area && !(draft && draft.name === poly.area);
    const emphasized = selected || highlightAll || (dragTarget && dragTarget.kind === 'vertex' && dragTarget.area === poly.area);
    traceAreaPolygon(ctx, poly.points, tx, ty, true);
    ctx.fillStyle = emphasized ? 'rgba(244,119,33,0.30)' : AREA_FILL;
    ctx.fill();
    ctx.strokeStyle = emphasized ? '#ffb066' : AREA_STROKE;
    ctx.lineWidth = emphasized ? 3 : 2;
    ctx.stroke();
    const label = poly.area;
    ctx.font = '600 13px sans-serif';
    const lx = tx(Math.min(...poly.points.map(p => p.x)));
    const ly = ty(Math.min(...poly.points.map(p => p.y))) - 6;
    ctx.lineWidth = 3; ctx.strokeStyle = 'rgba(255,255,255,0.9)'; ctx.strokeText(label, lx + 4, ly);
    ctx.fillStyle = '#102a43'; ctx.fillText(label, lx + 4, ly);
    // Draggable vertex handles: larger solid dots in drag mode so a press
    // lands on the vertex, not just inside the polygon fill.
    if (fpEditMode && fpStep === 'areas') {
      for (const p of poly.points) {
        ctx.beginPath(); ctx.arc(tx(p.x), ty(p.y), (dragTarget && dragTarget.kind === 'vertex' && dragTarget.area === poly.area) ? 6 : 3.5, 0, Math.PI * 2);
        ctx.fillStyle = '#ffffff'; ctx.fill();
        ctx.strokeStyle = emphasized ? '#ffb066' : AREA_STROKE; ctx.lineWidth = 2; ctx.stroke();
      }
    }
  }
  if (draft && draft.points && draft.points.length) {
    const closing = draft.points.length > 2;
    traceAreaPolygon(ctx, draft.points, tx, ty, false);
    if (closing) {
      ctx.fillStyle = 'rgba(244,119,33,0.10)';
      ctx.fill();
    }
    ctx.strokeStyle = AREA_STROKE;
    ctx.setLineDash([8, 5]);
    ctx.lineWidth = 3;
    ctx.stroke();
    ctx.setLineDash([]);
    for (const p of draft.points) {
      ctx.fillStyle = '#ffffff'; ctx.beginPath(); ctx.arc(tx(p.x), ty(p.y), 5, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = AREA_STROKE; ctx.lineWidth = 2; ctx.stroke();
    }
  }
}
async function saveAreaPolygon() {
  if (!fpEditMode) { setPlanMsg('Click Edit floorplan to modify.', true); return; }
  const name = $('fp-area-polygon-select') ? $('fp-area-polygon-select').value : '';
  if (!name) return setPlanMsg('Select an area to trace its boundary.', true);
  if (areaDraft.length < 3) return setPlanMsg('Click at least 3 boundary points first.', true);
  const pts = areaDraft.map(p => [Math.round(p.x), Math.round(p.y)]);
  try {
    await api('/v1/ui/floorplans/' + encodeURIComponent(currentFloor) + '/areas',
      { method: 'POST', body: JSON.stringify({ area: name, points: pts }) });
    areaDraft = []; areaDrawMode = false;
    updateModeButtons(); updateFpHint();
    setPlanMsg('boundary for area ' + name + ' saved (geometry only; use Assign to stage memberships)');
    await loadFloorData();    refreshPendingBadge();
  } catch (e) { setPlanMsg(e.message, true); status(e.message, 'bad'); }
}
async function assignAreaPolygon() {
  if (!fpEditMode) { setPlanMsg('Click Edit floorplan to modify.', true); return; }
  const name = $('fp-area-polygon-select') ? $('fp-area-polygon-select').value : '';
  if (!name) return setPlanMsg('Select an area first.', true);
  try {
    const r = await api('/v1/ui/floorplans/' + encodeURIComponent(currentFloor) + '/areas/' + encodeURIComponent(name) + '/assign',
      { method: 'POST', body: '{}' });
    const skipped = (r.not_in_fleet || []);
    setPlanMsg('area ' + name + ': staged ' + (r.assigned || []).length + ' AP membership(s)'
      + (skipped.length ? ' (not in fleet: ' + skipped.join(', ') + ')' : '')
      + ' — review pending changes to commit');
    await loadFloorData();    refreshPendingBadge();
  } catch (e) { setPlanMsg(e.message, true); status(e.message, 'bad'); }
}
function renderAreaInspector(fp) {
  const el = $('fp-area-inspector');
  if (!el) return;
  if (areaDraft.length) {
    el.replaceChildren(mk('span', { class: 'muted' },
      'Draft boundary for ' + ($('fp-area-polygon-select') ? $('fp-area-polygon-select').value : '?') +
      ': ' + areaDraft.length + ' point(s) — double-click to finish, then Save boundary.'));
    return;
  }
  const poly = selectedAreaName ? areaPolygonFor(fp, selectedAreaName) : null;
  if (!poly) {
    el.replaceChildren(mk('span', { class: 'muted' }, 'Click a shaded area on the plan to inspect it.'));
    return;
  }
  const inside = (fp.ap_placements || []).filter(p => polygonContains(poly, p.x, p.y)).map(p => p.ap);
  const fleetArea = areas.find(a => a.name === poly.area);
  const apList = inside.length ? inside.join(', ') : '(no placed APs inside)';
  const head = mk('div', null, mk('b', null, poly.area), ' · floor ' + fp.floor + ' · ' + poly.points.length + ' vertices');
  const detail = mk('div', { class: 'muted mt8' },
    'APs inside: ' + apList +
    (fleetArea && fleetArea.aps && fleetArea.aps.length ? ' · configured membership: ' + fleetArea.aps.join(', ') : ''));
  if (!fpEditMode) { el.replaceChildren(head, detail); return; }
  const assignBtn = mk('button', { 'data-action': 'assign-area-polygon' }, 'Assign APs inside boundary');
  const delBtn = mk('button', { class: 'danger', 'data-action': 'delete-area-polygon' }, 'Delete boundary');
  el.replaceChildren(head, detail, mk('div', { class: 'fp-wall-controls' }, assignBtn, delBtn));
}
function polygonContains(poly, x, y) {
  const pts = poly.points || [];
  if (pts.length < 3) return false;
  let inside = false;
  let j = pts.length - 1;
  for (let i = 0; i < pts.length; i++) {
    const yi = pts[i].y, yj = pts[j].y, xi = pts[i].x, xj = pts[j].x;
    if (((yi > y) != (yj > y)) && (x < (xj - xi) * (y - yi) / (yj - yi) + xi)) inside = !inside;
    j = i;
  }
  return inside;
}
async function deleteAreaPolygon() {
  if (!fpEditMode || !selectedAreaName) return;
  try {
    await api('/v1/ui/floorplans/' + encodeURIComponent(currentFloor) + '/areas/' + encodeURIComponent(selectedAreaName),
      { method: 'DELETE' });
    status('boundary for ' + selectedAreaName + ' removed');
    selectedAreaName = null;
    await loadFloorData();    refreshPendingBadge();
  } catch (e) { status(e.message, 'bad'); }
}
async function importFloor() {
  if (!currentFloor) return status('select/create a floor first','bad');
  const file = $('fp-file').files[0]; if (!file) return status('choose a file','bad');
  const wmm = $('fp-import-w').value ? +$('fp-import-w').value : undefined;
  const wm = wmm !== undefined ? wmm / 1000 : undefined;
  const name = file.name.toLowerCase();
  const ext = name.includes('.') ? name.split('.').pop() : '';
  let body;
  if (['pdf','dxf','dwg','ifc','ifczip'].includes(ext)) {
    const buf = await file.arrayBuffer();
    body = {format: ext === 'ifczip' ? 'ifc' : ext, filename:file.name, data_base64:b64FromBuffer(buf), options:{page:+($('fp-page').value||1), width_m:wm}};
  } else {
    const text = await file.text();
    if (ext === 'svg' || text.trim().startsWith('<')) {
      body = {format:'svg', data:text, width_mm:wmm};
    } else if (ext === 'json') {
      body = {format:'json', data:text, width_mm:wmm};
    } else {
      const buf = await file.arrayBuffer();
      body = {format:'raster', filename:file.name, data_base64:b64FromBuffer(buf), options:{width_m:wm}};
    }
  }
  try {
    const r = await api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/import', {method:'POST', body:JSON.stringify(body)});
    if (r && r.floors && r.source) {
      pendingImport = r;
      $('fp-import-result').textContent = 'Imported '+r.source.format+' with '+r.floors.length+' floor(s). '+(r.warnings||[]).join('; ');
      const preview = $('fp-import-preview');
      preview.replaceChildren();
      const f0 = r.floors[0];
      if (f0 && f0.svg) preview.appendChild(previewFloorSvg(f0));
      const info = mk('div', { class: 'muted' }, r.floors.map(f => f.id+': '+f.name+' (length '+Math.round(f.width_m*1000)+' mm × width '+Math.round(f.height_m*1000)+' mm, '+f.walls.length+' walls)').join(' | '));
      preview.appendChild(info);
      $('fp-apply-import').classList.remove('hidden');
    } else {
      $('fp-import-result').textContent = 'Imported: scale '+r.scale_source+' ('+r.scale_confidence+' confidence), '+(r.warnings||[]).join('; ');
      await loadFloorData();      refreshPendingBadge();
    }
  } catch(e) { status(e.message,'bad'); }
}
async function applyImport() {
  if (!pendingImport) return;
  try {
    const r = await api('/v1/ui/floorplans/import/apply', {method:'POST', body:JSON.stringify({model:pendingImport})});
    pendingImport = null; $('fp-apply-import').classList.add('hidden'); $('fp-import-preview').replaceChildren();
    await loadFloorData();    refreshPendingBadge();
    if (r.floors && r.floors.length) { currentFloor = r.floors[0].floor; await loadFloorData(); await selectFloor(currentFloor); }
    status('imported floors applied');
  } catch(e) { status(e.message,'bad'); }
}

function renderWallInspector(fp) {
  const el = $('fp-wall-inspector');
  if (!el) return;
  const w = (fp.walls || []).find(x => x.id === selectedWallId);
  if (!w) {
    el.replaceChildren(mk('span', { class: 'muted' }, 'Click a wall on the plan to select it.'));
    return;
  }
  const len = Math.hypot(w.end.x - w.start.x, w.end.y - w.start.y);
  const head = mk('div', null,
    mk('b', null, w.id), ' · ', Math.round(len) + ' mm · ',
    Math.round(w.start.x) + ',' + Math.round(w.start.y) + ' → ' + Math.round(w.end.x) + ',' + Math.round(w.end.y));
  if (!fpEditMode) {
    const profName = w.profile || fp.default_wall_profile || '';
    let desc;
    if (w.attenuation_db != null) {
      desc = 'profile: ' + (profName || '(none)') + ' · explicit attenuation override: ' + w.attenuation_db + ' dB';
    } else if (profName) {
      desc = 'profile: ' + profName + ' · attenuation computed from complex refractive index/absorption (TMM)';
    } else {
      desc = 'profile: (none) · fallback attenuation: ' + (fp.default_wall_attenuation_db != null ? fp.default_wall_attenuation_db : '-') + ' dB';
    }
    el.replaceChildren(head, mk('div', { class: 'muted mt8' }, desc));
    return;
  }
  const sel = mk('select', { 'data-change': 'wall-profile', 'data-wall-id': w.id });
  sel.appendChild(mk('option', { value: '' }, '(floor default)'));
  profiles.forEach(p => sel.appendChild(mk('option', { value: p.name, selected: w.profile === p.name }, p.name)));
  const att = mk('input', { type: 'number', step: '0.5', class: 'w70', value: w.attenuation_db ?? '', placeholder: 'override dB', 'data-change': 'wall-atten', 'data-wall-id': w.id });
  const del = mk('button', { class: 'danger', 'data-action': 'delete-wall', 'data-wall-id': w.id }, 'Delete wall');
  const controls = mk('div', { class: 'fp-wall-controls' },
    mk('label', null, 'profile ', sel), mk('label', null, 'atten dB ', att), del);
  el.replaceChildren(head, controls);
}
function renderApInspector(fp) {
  const el = $('fp-ap-inspector');
  if (!el) return;
  const p = (fp.ap_placements || []).find(x => x.ap === selectedAp);
  if (!p) {
    el.replaceChildren(mk('span', { class: 'muted' }, 'Click an AP marker to inspect or move it.'));
    return;
  }
  const az = p.azimuth_deg != null ? p.azimuth_deg : (p.facing_deg != null ? p.facing_deg : 0);
  const elv = p.elevation_deg != null ? p.elevation_deg : -90;
  const head = mk('div', null,
    mk('b', null, p.ap), ' · floor ' + fp.floor + ' · ' + Math.round(p.x) + ',' + Math.round(p.y) + ' mm');
  const planned = plannedAps.find(a => a.name === p.ap);
  const detail = mk('div', { class: 'muted mt8' },
    (planned ? 'PLANNED · ' : '') +
    'height ' + Math.round(p.height_mm) + ' mm · antenna ' + (p.antenna_profile || 'default') +
    ' · azimuth ' + Number(az).toFixed(0) + '° · elevation ' + Number(elv).toFixed(0) +
    '° · tx ' + (p.tx_power_dbm != null ? Number(p.tx_power_dbm).toFixed(0) + ' dBm' : 'default') +
    ' · gain ' + (p.antenna_gain_dbi != null ? p.antenna_gain_dbi : 3) + ' dBi');
  if (planned) {
    const spec = planned.radios.map(r => r.band + ' ' + (r.htmode || '20MHz') + (r.channel != null ? ' ch' + r.channel : '')).join(' · ');
    detail.textContent += ' · group ' + ((planned.groups && planned.groups.length) ? planned.groups.join(',') : '(none)') + ' · ' + spec;
  }
  if (!fpEditMode) {
    el.replaceChildren(head, detail);
    return;
  }
  const profileSel = mk('select', { id: 'fp-insp-profile', 'data-change': 'ap-insp-profile', 'data-ap': p.ap });
  [['', '(default)'], ['ceiling-omni', 'Ceiling omni'], ['omni', 'Omni'], ['wall-panel', 'Wall panel'], ['directional', 'Directional']]
    .forEach(([value, label]) => profileSel.appendChild(mk('option', { value, selected: (p.antenna_profile || '') === value }, label)));
  const otherFloors = floors.filter(f => f.floor !== fp.floor);
  const moveBtn = mk('button', { 'data-action': 'move-ap-on-plan' }, moveApMode ? 'Cancel moving' : 'Move on plan');
  const floorSel = mk('select', { id: 'fp-move-floor' });
  if (otherFloors.length) {
    otherFloors.forEach(f => floorSel.appendChild(mk('option', { value: f.floor }, f.floor + ' ' + (f.name || ''))));
  } else {
    floorSel.appendChild(mk('option', { value: '' }, '(no other floors)'));
  }
  const floorBtn = mk('button', { 'data-action': 'move-ap-floor', disabled: otherFloors.length === 0 }, 'Move to floor');
  const invBtn = mk('button', { class: 'danger', 'data-action': 'return-ap' }, 'Return to inventory');
  if (planned) {
    const placedReal = new Set((floors || []).flatMap(f => (f.ap_placements || []).map(x => x.ap)).filter(n => !plannedAps.some(pa => pa.name === n)));
    const targets = fleetAps.map(a => a.name || a).filter(n => !placedReal.has(n));
    const assignSel = mk('select', { id: 'fp-assign-target' });
    if (targets.length) targets.forEach(n => assignSel.appendChild(mk('option', { value: n }, n)));
    else assignSel.appendChild(mk('option', { value: '' }, '(no unplaced fleet APs)'));
    const assignBtn = mk('button', { 'data-action': 'assign-planned-ap', disabled: targets.length === 0 }, 'Assign to provisioned AP');
    const delBtn = mk('button', { class: 'danger', 'data-action': 'delete-planned-ap' }, 'Delete planned AP');
    const grpSel = mk('select', { id: 'fp-planned-group' });
    if (plannedGroups.length) plannedGroups.forEach(g => grpSel.appendChild(mk('option', { value: g, selected: (planned.groups || []).includes(g) }, g)));
    else grpSel.appendChild(mk('option', { value: '' }, '(no groups)'));
    const grpBtn = mk('button', { 'data-action': 'save-planned-group', disabled: plannedGroups.length === 0 }, 'Save group');
    const controls = mk('div', { class: 'fp-wall-controls' },
      mk('label', null, 'antenna ', profileSel),
      moveBtn, mk('label', null, 'floor ', floorSel), floorBtn,
      mk('label', null, 'group ', grpSel), grpBtn,
      mk('label', null, 'assign ', assignSel), assignBtn, delBtn);
    el.replaceChildren(head, detail, controls);
    return;
  }
  const areaSel = mk('select', { id: 'fp-ap-area', 'data-ap': p.ap });
  areaSel.appendChild(mk('option', { value: '' }, '(no area)'));
  const curArea = (fleetAps.find(a => a.name === p.ap) || {}).area || '';
  areas.forEach(a => areaSel.appendChild(mk('option', { value: a.name, selected: a.name === curArea }, a.name)));
  if (curArea && !areas.some(a => a.name === curArea)) areaSel.appendChild(mk('option', { value: curArea, selected: true }, curArea));
  const areaBtn = mk('button', { 'data-action': 'assign-area', 'data-ap': p.ap }, 'Save area');
  const controls = mk('div', { class: 'fp-wall-controls' },
    mk('label', null, 'antenna ', profileSel),
    moveBtn, mk('label', null, 'floor ', floorSel), floorBtn,
    mk('label', null, 'area ', areaSel), areaBtn, invBtn);
  el.replaceChildren(head, detail, controls);
}
function setPlanMsg(msg, bad=false) {
  const el = $('fp-plan-msg');
  if (el) { el.textContent = msg || ''; el.className = bad ? 'bad' : 'muted'; }
}
async function createPlannedAp() {
  if (!fpEditMode) { setPlanMsg('Click Edit floorplan to modify.', true); return status('click Edit floorplan to modify','bad'); }
  let name = ($('fp-plan-name').value || '').trim();
  if (!name) {
    const taken = new Set([...fleetAps.map(a => a.name || a), ...plannedAps.map(a => a.name), ...apInputs.map(a => a.ap)]);
    for (let i = 1; i < 1000; i++) {
      const cand = 'planned-' + String(i).padStart(2, '0');
      if (!taken.has(cand)) { name = cand; break; }
    }
    if ($('fp-plan-name')) $('fp-plan-name').value = name;
  }
  const group = $('fp-plan-group') ? $('fp-plan-group').value : '';
  if (!group) { setPlanMsg('Select an AP group for the planned AP.', true); return status('select an AP group','bad'); }
  const tx = $('fp-plan-tx').value ? +$('fp-plan-tx').value : null;
  const radios = [];
  for (const band of ['2g', '5g', '6g']) {
    const hm = $('fp-plan-' + band).value;
    if (!hm) continue;
    radios.push({ band, htmode: hm, tx_power_dbm: tx });
  }
  if (!radios.length) { setPlanMsg('Select at least one planned radio.', true); return status('select at least one planned radio','bad'); }
  try {
    await api('/v1/ui/planned-aps', {method:'POST', body:JSON.stringify({ name, groups: [group], radios })});
    await loadFloorData();    refreshPendingBadge();
    if ($('fp-ap-select')) $('fp-ap-select').value = name;
    setPlanMsg('Created planned AP ' + name + ' — select it in the AP dropdown and place it on the plan.');
    status('planned AP created: ' + name);
  } catch(e) { setPlanMsg(e.message, true); status(e.message,'bad'); }
}
async function deletePlannedAp() {
  if (!selectedAp) return status('select a planned AP first','bad');
  const name = selectedAp;
  try {
    await api('/v1/ui/planned-aps/' + encodeURIComponent(name), {method:'DELETE'});
    selectedAp = null;
    await loadFloorData();    refreshPendingBadge();
    setPlanMsg('Deleted planned AP ' + name);
    status('planned AP deleted: ' + name);
  } catch(e) { setPlanMsg(e.message, true); status(e.message,'bad'); }
}
async function savePlannedGroup() {
  if (!selectedAp) return status('select a planned AP first','bad');
  const planned = plannedAps.find(a => a.name === selectedAp);
  if (!planned) return status('selected AP is not planned','bad');
  const sel = $('fp-planned-group');
  const group = sel ? sel.value : '';
  if (!group) return status('select an AP group','bad');
  try {
    await api('/v1/ui/planned-aps', {method:'POST', body:JSON.stringify({
      name: planned.name, model: planned.model || null, groups: [group], radios: planned.radios || []
    })});
    await loadFloorData();    refreshPendingBadge();
    setPlanMsg('Saved group for ' + planned.name + ': ' + group);
    status('planned AP group saved');
  } catch(e) { setPlanMsg(e.message, true); status(e.message,'bad'); }
}
async function assignPlannedAp() {
  if (!selectedAp) return status('select a planned AP first','bad');
  const sel = $('fp-assign-target');
  const to = sel ? sel.value : '';
  if (!to) return status('select a provisioned AP','bad');
  const name = selectedAp;
  try {
    await api('/v1/ui/planned-aps/' + encodeURIComponent(name) + '/assign', {method:'POST', body:JSON.stringify({ to })});
    selectedAp = to;
    await loadFloorData();    refreshPendingBadge();
    setPlanMsg('Assigned ' + name + ' → ' + to);
    status('assigned planned AP ' + name + ' → ' + to);
  } catch(e) { setPlanMsg(e.message, true); status(e.message,'bad'); }
}
async function updateApAntennaProfile(ap, profileName) {
  if (!fpEditMode) return status('click Edit floorplan to modify', 'bad');
  const fp = floors.find(f => f.floor === currentFloor);
  const p = fp && (fp.ap_placements || []).find(x => x.ap === ap);
  if (!p) return;
  const prof = profileName ? ANTENNA_PROFILES[profileName] : null;
  const az = p.azimuth_deg != null ? p.azimuth_deg : (p.facing_deg != null ? p.facing_deg : 0);
  const body = {
    x: Math.round(p.x), y: Math.round(p.y), height_mm: Math.round(p.height_mm),
    antenna_profile: profileName || null,
    azimuth_deg: az,
    elevation_deg: prof ? prof.elevation : (p.elevation_deg != null ? p.elevation_deg : -90),
    tx_power_dbm: p.tx_power_dbm,
    antenna_gain_dbi: prof ? prof.gain : (p.antenna_gain_dbi != null ? p.antenna_gain_dbi : 3),
  };
  try {
    await api('/v1/ui/floorplans/' + encodeURIComponent(currentFloor) + '/aps/' + encodeURIComponent(ap),
      { method: 'POST', body: JSON.stringify(body) });
    await loadFloorData();    refreshPendingBadge();
    status('antenna profile for ' + ap + ' set to ' + (profileName || 'default'));
  } catch (e) { status(e.message, 'bad'); }
}
async function overrideWall(id, profile) {
  try { await api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/walls/'+encodeURIComponent(id), {method:'POST', body:JSON.stringify({profile:profile||null})}); await selectFloor(currentFloor); refreshPendingBadge(); }
  catch(e) { status(e.message,'bad'); }
}
async function overrideWallAtt(id, val) {
  try { await api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/walls/'+encodeURIComponent(id), {method:'POST', body:JSON.stringify({attenuation_db:val===''?null:+val})}); await selectFloor(currentFloor); refreshPendingBadge(); }
  catch(e) { status(e.message,'bad'); }
}
async function deleteWall(id) {
  try { await api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/walls/'+encodeURIComponent(id), {method:'DELETE'}); if (selectedWallId === id) selectedWallId = null; await selectFloor(currentFloor); refreshPendingBadge(); }
  catch(e) { status(e.message,'bad'); }
}

function togglePlaceAp() {
  if (!fpEditMode) return status('click Edit floorplan to modify','bad');
  if (!currentFloor) return status('select a floor','bad');
  const ap = $('fp-ap-select').value; if (!ap) return status('no AP selected','bad');
  placeApMode = !placeApMode; moveApMode = false; probeMode = false; measureMode = false; measurePts = []; drawWallMode = false; wallPts = []; dragTarget = null;
  updateModeButtons(); updateFpHint();
  const fp = floors.find(f => f.floor === currentFloor); if (fp) { renderApInspector(fp); drawFloor(fp); }
}
async function placeApAt(pos) {
  const ap = $('fp-ap-select').value; if (!ap) return status('no AP selected','bad');
  const body = {x:Math.round(pos.x), y:Math.round(pos.y), height_mm:Math.round(+$('fp-ap-height').value),
    antenna_profile: $('fp-ap-profile') ? ($('fp-ap-profile').value || null) : null,
    azimuth_deg:+$('fp-ap-azimuth').value, elevation_deg:+$('fp-ap-elevation').value,
    tx_power_dbm:$('fp-ap-tx').value?+$('fp-ap-tx').value:null, antenna_gain_dbi:+$('fp-ap-gain').value};
  try {
    await api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/aps/'+encodeURIComponent(ap), {method:'POST', body:JSON.stringify(body)});
    placeApMode = false; updateModeButtons();
    await loadFloorData();    refreshPendingBadge();
    selectedAp = ap; moveApMode = false;
    const fp = floors.find(f => f.floor === currentFloor);
    if (fp) { renderApInspector(fp); drawFloor(fp); }
    status('AP placed');
    updateFpHint('Placed '+ap+' at '+Math.round(pos.x)+', '+Math.round(pos.y)+' mm');
  } catch(e) { status(e.message,'bad'); }
}
async function moveApOnPlan(pos) {
  if (!selectedAp) return status('select an AP first','bad');
  const fp = drawFloor.current; const p = fp && (fp.ap_placements || []).find(x => x.ap === selectedAp);
  if (!p) return status('selected AP is not on this floor','bad');
  const az = p.azimuth_deg != null ? p.azimuth_deg : (p.facing_deg != null ? p.facing_deg : 0);
  const elv = p.elevation_deg != null ? p.elevation_deg : -90;
  const body = { x: Math.round(pos.x), y: Math.round(pos.y), height_mm: Math.round(p.height_mm), antenna_profile: p.antenna_profile || null,
    azimuth_deg: az, elevation_deg: elv,
    tx_power_dbm: p.tx_power_dbm, antenna_gain_dbi: p.antenna_gain_dbi != null ? p.antenna_gain_dbi : 3 };
  try {
    await api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/aps/'+encodeURIComponent(selectedAp), {method:'POST', body:JSON.stringify(body)});
    moveApMode = false; updateModeButtons();
    await loadFloorData();    refreshPendingBadge();
    status('AP moved');
    updateFpHint('Moved '+selectedAp+' to '+Math.round(pos.x)+', '+Math.round(pos.y)+' mm');
  } catch(e) { status(e.message,'bad'); }
}
async function moveApToFloor() {
  if (!selectedAp) return status('select an AP first','bad');
  const sel = $('fp-move-floor'); const toFloor = sel ? sel.value : '';
  if (!toFloor) return status('select a target floor','bad');
  const ap = selectedAp;
  try {
    await api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/aps/'+encodeURIComponent(ap)+'/move',
      { method: 'POST', body: JSON.stringify({ to_floor: toFloor }) });
    moveApMode = false; currentFloor = toFloor; selectedAp = ap;
    await loadFloorData();    refreshPendingBadge();
    status('AP moved to floor ' + toFloor);
    updateFpHint('Moved '+ap+' to floor '+toFloor);
  } catch(e) { status(e.message,'bad'); }
}
async function returnApToInventory() {
  if (!selectedAp) return status('select an AP first','bad');
  const ap = selectedAp;
  try {
    await api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/aps/'+encodeURIComponent(ap), { method: 'DELETE' });
    selectedAp = null; moveApMode = false;
    await loadFloorData();    refreshPendingBadge();
    status('AP returned to inventory');
    updateFpHint();
  } catch(e) { status(e.message,'bad'); }
}
function toggleProbe() {
  if (!simData || simData.floor !== currentFloor) return status('run Simulate coverage first','bad');
  probeMode = !probeMode; placeApMode = false; moveApMode = false; measureMode = false; measurePts = []; drawWallMode = false; wallPts = []; dragTarget = null;
  updateModeButtons(); updateFpHint();
}
function probeAt(pos) {
  if (!simData || !simData.points || !simData.points.length) return status('run Simulate coverage first','bad');
  let best = null, bd = Infinity;
  for (const p of simData.points) {
    const dx = p.x - pos.x, dy = p.y - pos.y, d = dx*dx + dy*dy;
    if (d < bd) { bd = d; best = p; }
  }
  probeMode = false; probePos = { x: pos.x, y: pos.y };
  updateModeButtons();
  const sig = best && best.signal_dbm != null ? best.signal_dbm.toFixed(1) + ' dBm' : 'no signal';
  let msg = 'Probe at ' + Math.round(pos.x) + ', ' + Math.round(pos.y) + ' mm: ' + (best && best.best_ap ? best.best_ap : 'no AP') + ' ' + sig;
  if (best && best.second_ap && best.second_dbm != null) msg += ' · second ' + best.second_ap + ' ' + best.second_dbm.toFixed(1) + ' dBm';
  if (best) msg += best.blind ? ' · blind' : ' · covered';
  $('rf-summary').textContent = msg;
  updateFpHint(msg);
  const fp = floors.find(f => f.floor === currentFloor); if (fp) drawFloor(fp);
  status('probed');
}

const RF_COLOR_STOPS = [
  [-95, [20, 24, 82, 0]],
  [-88, [42, 63, 152, 100]],
  [-80, [31, 120, 180, 160]],
  [-72, [44, 162, 95, 200]],
  [-64, [166, 217, 106, 220]],
  [-56, [255, 217, 47, 232]],
  [-48, [253, 174, 97, 240]],
  [-40, [227, 74, 51, 246]],
  [-30, [179, 0, 0, 252]],
];
function rfColor(dbm) {
  if (dbm === null || dbm === undefined || !isFinite(dbm)) return [68, 68, 68, 0];
  const stops = RF_COLOR_STOPS;
  if (dbm <= stops[0][0]) return stops[0][1];
  for (let i = 1; i < stops.length; i++) {
    const [d1, c1] = stops[i];
    if (dbm <= d1) {
      const [d0, c0] = stops[i - 1];
      const t = (dbm - d0) / (d1 - d0);
      return [0, 1, 2, 3].map(k => Math.round(c0[k] + (c1[k] - c0[k]) * t));
    }
  }
  return stops[stops.length - 1][1];
}
function stopSimAnimation() {
  if (simAnim && simAnim.raf) cancelAnimationFrame(simAnim.raf);
  simAnim = null;
}
function startSimAnimation(fp) {
  stopSimAnimation();
  if (!simData || !simData.points || !simData.points.length) return;
  const sources = (fp.ap_placements || []).map(p => ({ x: p.x, y: p.y }));
  if (!sources.length) return;
  let maxDist = 1;
  for (const pt of simData.points) {
    let md = Infinity;
    for (const s of sources) { const d = Math.hypot(pt.x - s.x, pt.y - s.y); if (d < md) md = d; }
    if (md > maxDist) maxDist = md;
  }
  const anim = { floor: simData.floor, sources, maxDist, start: performance.now(), duration: 1800, raf: 0 };
  simAnim = anim;
  const tick = () => {
    if (simAnim !== anim) return;
    const fpNow = floors.find(f => f.floor === anim.floor);
    if (fpNow) drawFloor(fpNow);
    if (performance.now() - anim.start < anim.duration) {
      anim.raf = requestAnimationFrame(tick);
    } else {
      anim.raf = 0;
      simAnim = null;
      const endFp = floors.find(f => f.floor === anim.floor);
      if (endFp) drawFloor(endFp);
    }
  };
  anim.raf = requestAnimationFrame(tick);
}
function stopWaveAnimation() {
  if (waveAnim && waveAnim.raf) cancelAnimationFrame(waveAnim.raf);
  waveAnim = null;
}
function facingPenaltyJs(ap, dx, dy, dz) {
  const profile = ap.antenna_profile ? ANTENNA_PROFILES[ap.antenna_profile] : null;
  if (profile) {
    if (!profile.directional) return 0;
    const azr = (ap.azimuth_deg == null ? 0 : ap.azimuth_deg) * Math.PI / 180;
    const elr = (ap.elevation_deg == null ? profile.elevation : ap.elevation_deg) * Math.PI / 180;
    const sa = Math.sin(azr), ca = Math.cos(azr), se = Math.sin(elr), ce = Math.cos(elr);
    const b = [sa * ce, -ca * ce, se];
    const h = [ca, sa, 0];
    const v = [-sa * se, ca * se, ce];
    const len = Math.hypot(dx, dy, dz);
    if (len < 1e-9) return 0;
    const ux = dx / len, uy = dy / len, uz = dz / len;
    const db = ux * b[0] + uy * b[1] + uz * b[2];
    if (db <= 0) return profile.ftb;
    const dh = ux * h[0] + uy * h[1] + uz * h[2];
    const dv = ux * v[0] + uy * v[1] + uz * v[2];
    const thetaH = Math.atan2(dh, db), thetaV = Math.atan2(dv, db);
    const exponent = hpbw => Math.log(0.5) / Math.log(Math.cos(hpbw * Math.PI / 360));
    const ph = Math.pow(Math.max(0, Math.cos(thetaH)), exponent(profile.hpbwH));
    const pv = Math.pow(Math.max(0, Math.cos(thetaV)), exponent(profile.hpbwV));
    const floor = Math.pow(10, -profile.ftb / 10);
    const power = Math.max(floor, ph * pv);
    return Math.max(0, Math.min(profile.ftb, -10 * Math.log10(power)));
  }
  if (ap.azimuth_deg == null) return 0;
  const elev = ap.elevation_deg == null ? -90 : ap.elevation_deg;
  if (elev <= -89.5) return 0;
  const azr = ap.azimuth_deg * Math.PI / 180, elr = elev * Math.PI / 180;
  const bx = Math.sin(azr) * Math.cos(elr);
  const by = -Math.cos(azr) * Math.cos(elr);
  const bz = Math.sin(elr);
  const len = Math.hypot(dx, dy, dz);
  if (len < 1e-9) return 0;
  const dot = Math.max(-1, Math.min(1, (dx * bx + dy * by + dz * bz) / len));
  return 10 * (1 - dot);
}
function startWaveAnimation(fp, wave) {
  stopSimAnimation(); stopWaveAnimation();
  if (!wave || !wave.cols || !wave.rows || !wave.sources || !wave.sources.length) return false;
  const n = wave.cols * wave.rows;
  const c0 = 0.299792458;
  const c2 = Math.pow(c0 * wave.dt_ns / wave.step_m, 2);
  const coeffW = new Float32Array(n), coeffF = new Float32Array(n);
  const dampW = new Float32Array(n), dampF = new Float32Array(n);
  for (let i = 0; i < n; i++) {
    coeffW[i] = c2 / Math.max(0.25, wave.n2[i] || 1);
    coeffF[i] = c2 / Math.max(0.25, wave.free_n2[i] || 1);
    dampW[i] = Math.max(0.02, Math.min(1, wave.damping[i] == null ? 1 : wave.damping[i]));
    dampF[i] = Math.max(0.02, Math.min(1, wave.free_damping[i] == null ? 1 : wave.free_damping[i]));
  }
  const omega = wave.omega_rad_per_ns;
  const tau = omega > 1e-9 ? 2 * Math.PI / omega : 1;
  const alpha = 1 - Math.exp(-wave.dt_ns / tau);
  // Group transmitters by channel: APs on the same channel add coherently
  // (can cancel); APs on different channels are simulated/displayed separately
  // so they never cancel each other. Unassigned channels stay independent.
  const groups = new Map();
  for (let si = 0; si < wave.sources.length; si++) {
    const name = (wave.source_aps || [])[si];
    const ap = apInputs.find(a => a.ap === name && a.floor === wave.floor && a.band === wave.band);
    if (!ap) continue;
    const ch = (wave.source_channels || [])[si];
    const key = (ch === null || ch === undefined) ? 'ap:' + ap.ap : 'ch:' + ch;
    if (!groups.has(key)) groups.set(key, { key, aps: [], sources: [] });
    const g = groups.get(key);
    g.aps.push(ap);
    g.sources.push(wave.sources[si]);
  }
  const states = [];
  for (const g of groups.values()) {
    states.push({
      key: g.key, aps: g.aps, sources: g.sources, ap: g.aps[0], src: g.sources[0],
      ew: new Float32Array(n), pw: new Float32Array(n), nw: new Float32Array(n),
      ef: new Float32Array(n), pf: new Float32Array(n), nf: new Float32Array(n),
      avgW: new Float32Array(n), avgF: new Float32Array(n),
    });
  }
  if (!states.length) return false;
  for (const st of states) {
    st.srcSet = new Set(st.sources);
    st.srcCounts = new Map();
    for (const s of st.sources) st.srcCounts.set(s, (st.srcCounts.get(s) || 0) + 1);
  }
  const off = document.createElement('canvas');
  off.width = wave.cols; off.height = wave.rows;
  const octx = off.getContext('2d');
  const img = octx.createImageData(wave.cols, wave.rows);
  const maxSteps = Math.min(wave.max_steps, Math.ceil(100.0 / wave.dt_ns));
  const anim = {
    floor: wave.floor || (fp && fp.floor), band: wave.band, cols: wave.cols, rows: wave.rows, step_m: wave.step_m,
    states, coeffW, coeffF, dampW, dampF, off, octx, img,
    frequency_mhz: wave.frequency_mhz, dt_ns: wave.dt_ns, omega, maxSteps, step: 0, time_ns: 0, raf: 0, done: false,
  };
  waveAnim = anim;
  const doStep = () => {
    const t = anim.step * anim.dt_ns;
    const ramp = Math.min(1, t / 2.0);
    const srcAmp = 0.5 * c2 * Math.sin(omega * t) * ramp;
    const cols = anim.cols, rows = anim.rows;
    for (const st of states) {
      const ew = st.ew, pw = st.pw, nw = st.nw, ef = st.ef, pf = st.pf, nf = st.nf;
      for (let r = 0; r < rows; r++) {
        for (let c = 0; c < cols; c++) {
          const i = r * cols + c;
          let lapW = -4 * ew[i], lapF = -4 * ef[i];
          if (c > 0) { lapW += ew[i - 1]; lapF += ef[i - 1]; }
          if (c + 1 < cols) { lapW += ew[i + 1]; lapF += ef[i + 1]; }
          if (r > 0) { lapW += ew[i - cols]; lapF += ef[i - cols]; }
          if (r + 1 < rows) { lapW += ew[i + cols]; lapF += ef[i + cols]; }
          let vw = (2 * ew[i] - pw[i] + coeffW[i] * lapW) * dampW[i];
          let vf = (2 * ef[i] - pf[i] + coeffF[i] * lapF) * dampF[i];
          if (st.srcSet && st.srcSet.has(i)) { vw += srcAmp * (st.srcCounts.get(i) || 1); vf += srcAmp * (st.srcCounts.get(i) || 1); }
          nw[i] = vw; nf[i] = vf;
        }
      }
      st.pw = ew; st.ew = nw; st.nw = pw;
      st.pf = ef; st.ef = nf; st.nf = pf;
      for (let i = 0; i < n; i++) {
        st.avgW[i] += (st.ew[i] * st.ew[i] - st.avgW[i]) * alpha;
        st.avgF[i] += (st.ef[i] * st.ef[i] - st.avgF[i]) * alpha;
      }
    }
    anim.step++;
    anim.time_ns = anim.step * anim.dt_ns;
  };
  const stepsPerFrame = Math.max(1, Math.ceil(maxSteps / 180));
  const tick = () => {
    if (waveAnim !== anim) return;
    for (let k = 0; k < stepsPerFrame && anim.step < maxSteps; k++) doStep();
    const fpNow = floors.find(f => f.floor === anim.floor);
    if (fpNow) drawFloor(fpNow);
    if (anim.step < maxSteps) {
      anim.raf = requestAnimationFrame(tick);
    } else {
      anim.raf = 0; anim.done = true;
      waveAnim = null;
      const endFp = floors.find(f => f.floor === anim.floor);
      if (endFp) drawFloor(endFp);
      status('simulated');
    }
  };
  anim.raf = requestAnimationFrame(tick);
  return true;
}
function drawWaveFrame(ctx, fp, pad, scale, anim) {
  const { cols, rows, states } = anim;
  const maxF = states.map(() => 0);
  for (let si = 0; si < states.length; si++) {
    const f = states[si].avgF;
    let m = 0;
    for (let i = 0; i < f.length; i++) if (f[i] > m) m = f[i];
    maxF[si] = m;
  }
  const data = anim.img.data;
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      const i = r * cols + c;
      let best = null;
      for (let si = 0; si < states.length; si++) {
        const st = states[si];
        if (st.avgF[i] <= maxF[si] * 1e-5 || maxF[si] <= 1e-30) continue;
        const ratio = Math.max(1e-6, Math.sqrt(Math.max(st.avgW[i], 1e-30) / Math.max(st.avgF[i], 1e-30)));
        const excess = Math.max(-6, Math.min(120, -20 * Math.log10(ratio)));
        const px = (c + 0.5) * anim.step_m, py = (r + 0.5) * anim.step_m;
        const freqMhz = anim.frequency_mhz || (simData && simData.frequency_mhz) || 5500;
        for (const ap of (st.aps || [st.ap])) {
          const dx = px - ap.x, dy = py - ap.y, dz = ap.height_m - 1.0;
          const dist = Math.max(0.5, Math.hypot(dx, dy, dz));
          const fspl = 20 * Math.log10(dist) + 20 * Math.log10(freqMhz) - 27.55;
          const sig = (ap.tx_power_dbm + ap.antenna_gain_dbi) - fspl - facingPenaltyJs(ap, dx, dy, dz) - excess;
          if (best === null || sig > best) best = sig;
        }
      }
      const col = best === null ? [0, 0, 0, 0] : rfColor(best);
      const o = i * 4;
      if (o + 3 < data.length) {
        data[o] = col[0]; data[o + 1] = col[1]; data[o + 2] = col[2]; data[o + 3] = col[3];
      }
    }
  }
  anim.octx.putImageData(anim.img, 0, 0);
  ctx.save();
  ctx.beginPath();
  ctx.rect(pad, pad, fp.width_mm * scale, fp.height_mm * scale);
  ctx.clip();
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = 'high';
  ctx.drawImage(anim.off, 0, 0, cols, rows, pad, pad, cols * anim.step_m * 1000 * scale, rows * anim.step_m * 1000 * scale);
  ctx.restore();
  const label = 't = ' + Number(anim.time_ns || 0).toFixed(1) + ' ns / 100 ns';
  ctx.font = '700 20px sans-serif';
  ctx.lineWidth = 5; ctx.strokeStyle = 'rgba(255,255,255,0.9)'; ctx.strokeText(label, pad + 12, pad + 30);
  ctx.fillStyle = '#102a43'; ctx.fillText(label, pad + 12, pad + 30);
}

function drawRfHeatmap(ctx, fp, pad, scale, anim) {
  if (!simData || simData.floor !== fp.floor || !simData.cols || !simData.rows) return;
  const off = document.createElement('canvas');
  off.width = simData.cols;
  off.height = simData.rows;
  const octx = off.getContext('2d');
  const img = octx.createImageData(simData.cols, simData.rows);
  const data = img.data;
  const pts = simData.points || [];
  const progress = anim ? Math.min(1, (performance.now() - anim.start) / anim.duration) : 1;
  const revealDist = anim ? progress * anim.maxDist * 1.04 : Infinity;
  for (let i = 0; i < pts.length && i * 4 + 3 < data.length; i++) {
    if (anim && progress < 1) {
      let md = Infinity;
      for (const s of anim.sources) { const d = Math.hypot(pts[i].x - s.x, pts[i].y - s.y); if (d < md) md = d; }
      if (md > revealDist) { data[i * 4 + 3] = 0; continue; }
    }
    const col = rfColor(pts[i].signal_dbm);
    data[i * 4] = col[0]; data[i * 4 + 1] = col[1]; data[i * 4 + 2] = col[2]; data[i * 4 + 3] = col[3];
  }
  octx.putImageData(img, 0, 0);
  ctx.save();
  ctx.beginPath();
  ctx.rect(pad, pad, fp.width_mm * scale, fp.height_mm * scale);
  ctx.clip();
  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = 'high';
  ctx.drawImage(off, 0, 0, simData.cols, simData.rows, pad, pad, simData.cols * simData.step_m * 1000 * scale, simData.rows * simData.step_m * 1000 * scale);
  ctx.restore();
}
function refreshRfApOptions() {
  const sel = $('rf-ap-overlay');
  if (!sel) return;
  const bandEl = $('rf-band');
  const band = bandEl ? bandEl.value : '';
  const current = sel.value;
  const names = [...new Set(apInputs.filter(a => a.floor === currentFloor && a.band === band).map(a => a.ap))];
  sel.replaceChildren(mk('option', { value: '' }, 'Best signal (all APs)'), ...names.map(n => mk('option', { value: n }, n)));
  if (current && names.includes(current)) sel.value = current;
}
function drawFloor(fp) {
  updateLocateNote();
  const c = $('fp-canvas'), ctx = c.getContext('2d');
  ctx.clearRect(0,0,c.width,c.height);
  drawFloor.current = fp || null;
  if (!fp) return;
  const pad = 20, scale = Math.min((c.width-2*pad)/fp.width_mm, (c.height-2*pad)/fp.height_mm);
  const tx = x => pad + x*scale, ty = y => pad + y*scale;
  drawFloor.transform = {pad, scale};
  const token = (drawFloor.token||0) + 1; drawFloor.token = token;
  const overlay = () => {
    if (drawFloor.token !== token) return;
    if (waveAnim && waveAnim.floor === fp.floor) drawWaveFrame(ctx, fp, pad, scale, waveAnim);
    else drawRfHeatmap(ctx, fp, pad, scale, simAnim);
    if (simAnim && !waveAnim) {
      const prog = Math.min(1, (performance.now() - simAnim.start) / simAnim.duration);
      if (prog < 1) {
        for (const s of simAnim.sources) {
          const rad = prog * simAnim.maxDist * scale;
          ctx.strokeStyle = 'rgba(255,255,255,0.65)'; ctx.lineWidth = 4;
          ctx.beginPath(); ctx.arc(tx(s.x), ty(s.y), rad, 0, Math.PI * 2); ctx.stroke();
          ctx.strokeStyle = 'rgba(11,107,203,0.5)'; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.arc(tx(s.x), ty(s.y), rad, 0, Math.PI * 2); ctx.stroke();
        }
      }
    }
    if (!(fp.background || fp.image_svg) || fpEditMode) {
      for (const w of fp.walls) {
        if (fp.background || fp.image_svg) {
          ctx.strokeStyle = 'rgba(11,107,203,0.55)'; ctx.lineWidth = 1.5;
          ctx.beginPath(); ctx.moveTo(tx(w.start.x),ty(w.start.y)); ctx.lineTo(tx(w.end.x),ty(w.end.y)); ctx.stroke();
        } else {
          ctx.strokeStyle = 'rgba(255,255,255,0.85)'; ctx.lineWidth = 7;
          ctx.beginPath(); ctx.moveTo(tx(w.start.x),ty(w.start.y)); ctx.lineTo(tx(w.end.x),ty(w.end.y)); ctx.stroke();
          ctx.strokeStyle = '#334e68'; ctx.lineWidth = 4;
          ctx.beginPath(); ctx.moveTo(tx(w.start.x),ty(w.start.y)); ctx.lineTo(tx(w.end.x),ty(w.end.y)); ctx.stroke();
        }
      }
    }
    if (selectedWallId) {
      const sw = (fp.walls || []).find(w => w.id === selectedWallId);
      if (sw) {
        ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 12;
        ctx.beginPath(); ctx.moveTo(tx(sw.start.x),ty(sw.start.y)); ctx.lineTo(tx(sw.end.x),ty(sw.end.y)); ctx.stroke();
        ctx.strokeStyle = '#f47721'; ctx.lineWidth = 7;
        ctx.beginPath(); ctx.moveTo(tx(sw.start.x),ty(sw.start.y)); ctx.lineTo(tx(sw.end.x),ty(sw.end.y)); ctx.stroke();
        if (fpEditMode && fpStep === 'walls') {
          for (const p of [sw.start, sw.end]) {
            ctx.beginPath(); ctx.arc(tx(p.x), ty(p.y), 6, 0, Math.PI * 2);
            ctx.fillStyle = '#ffffff'; ctx.fill();
            ctx.strokeStyle = '#f47721'; ctx.lineWidth = 2.5; ctx.stroke();
          }
        }
      }
    }
    if (measurePts.length) { ctx.strokeStyle='#d29922'; ctx.lineWidth=3; ctx.setLineDash([8,5]); ctx.beginPath(); ctx.moveTo(tx(measurePts[0].x),ty(measurePts[0].y)); if (measurePts[1]) ctx.lineTo(tx(measurePts[1].x),ty(measurePts[1].y)); ctx.stroke(); ctx.setLineDash([]); }
    if (wallPts.length) { ctx.strokeStyle='#0b6bcb'; ctx.lineWidth=4; ctx.setLineDash([8,5]); ctx.beginPath(); ctx.moveTo(tx(wallPts[0].x),ty(wallPts[0].y)); if (wallPts[1]) ctx.lineTo(tx(wallPts[1].x),ty(wallPts[1].y)); ctx.stroke(); ctx.setLineDash([]); }
    drawAreaPolygons(ctx, fp, tx, ty, { draft: areaDrawMode ? { name: ($('fp-area-polygon-select')||{}).value, points: areaDraft } : null, highlight: placeApMode || moveApMode || !!dragTarget });
    const activeBand = $('rf-band') ? $('rf-band').value : '';
    for (const p of fp.ap_placements) {
      const info = apInputs.find(a => a.ap === p.ap && a.band === activeBand);
      const selected = (selectedAp === p.ap) || ($('rf-ap-overlay') && $('rf-ap-overlay').value === p.ap);
      ctx.fillStyle = '#ffffff'; ctx.beginPath(); ctx.arc(tx(p.x),ty(p.y),16,0,Math.PI*2); ctx.fill();
      ctx.fillStyle = selected ? '#f47721' : '#0b6bcb'; ctx.beginPath(); ctx.arc(tx(p.x),ty(p.y),12,0,Math.PI*2); ctx.fill();
      ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(tx(p.x),ty(p.y),12,0,Math.PI*2); ctx.stroke();
      const isPlanned = plannedAps.some(pa => pa.name === p.ap);
      const label = (isPlanned ? '*' : '') + p.ap + (info && info.channel != null ? ' · ch ' + info.channel : '') + (info && info.band ? ' · ' + info.band : '');
      ctx.font = '600 16px sans-serif';
      ctx.lineWidth = 4; ctx.strokeStyle = 'rgba(255,255,255,0.9)'; ctx.strokeText(label, tx(p.x)+20, ty(p.y)-12);
      ctx.fillStyle = '#102a43'; ctx.fillText(label, tx(p.x)+20, ty(p.y)-12);
      const az = p.azimuth_deg != null ? p.azimuth_deg : (p.facing_deg != null ? p.facing_deg : null);
      const elv = p.elevation_deg != null ? p.elevation_deg : -90;
      const prof = ANTENNA_PROFILES[p.antenna_profile];
      const directional = prof ? prof.directional : true;
      if (directional && az != null && (prof ? true : elv > -85)) {
        const a = (az - 90) * Math.PI / 180;
        const len = 40 * Math.max(0.15, Math.cos(elv * Math.PI / 180));
        ctx.strokeStyle='#d98b00'; ctx.lineWidth=3; ctx.beginPath(); ctx.moveTo(tx(p.x),ty(p.y)); ctx.lineTo(tx(p.x)+Math.cos(a)*len, ty(p.y)+Math.sin(a)*len); ctx.stroke();
      }
    }
    if (fpCalOutcome && fpCalOutcome.floor === fp.floor && (!fpEditMode || fpStep === 'simulate')) {
      const byAp = new Map((fp.ap_placements || []).map(p => [p.ap, p]));
      for (const c of (fpCalOutcome.conflicts || [])) {
        const a = byAp.get(c.ap);
        if (!a) continue;
        const b = c.target_ap ? byAp.get(c.target_ap) : null;
        if (b && b !== a) {
          ctx.strokeStyle = 'rgba(198,40,40,0.75)'; ctx.lineWidth = 3; ctx.setLineDash([8,5]);
          ctx.beginPath(); ctx.moveTo(tx(a.x),ty(a.y)); ctx.lineTo(tx(b.x),ty(b.y)); ctx.stroke();
          ctx.setLineDash([]);
        }
        ctx.strokeStyle = '#c62828'; ctx.lineWidth = 3;
        ctx.beginPath(); ctx.arc(tx(a.x),ty(a.y),21,0,Math.PI*2); ctx.stroke();
        ctx.font = '600 12px sans-serif';
        const lbl = (c.kind || 'conflict').toUpperCase() + (c.target_ap ? ' → ' + c.target_ap : '');
        ctx.lineWidth = 3; ctx.strokeStyle = 'rgba(255,255,255,0.9)';
        ctx.strokeText(lbl, tx(a.x)+22, ty(a.y)+22);
        ctx.fillStyle = '#c62828'; ctx.fillText(lbl, tx(a.x)+22, ty(a.y)+22);
      }
      for (const u of (fpCalOutcome.updated || [])) {
        const a = byAp.get(u.ap);
        if (!a) continue;
        const az = a.azimuth_deg != null ? a.azimuth_deg : (a.facing_deg != null ? a.facing_deg : 0);
        const drawRay = (deg, color, dash) => {
          const rad = deg * Math.PI / 180;
          ctx.strokeStyle = color; ctx.lineWidth = 2.5; ctx.setLineDash(dash);
          ctx.beginPath(); ctx.moveTo(tx(a.x),ty(a.y));
          ctx.lineTo(tx(a.x) + Math.sin(rad) * 70, ty(a.y) - Math.cos(rad) * 70); ctx.stroke();
          ctx.setLineDash([]);
        };
        drawRay(az + Number(u.previous_bearing_offset_deg || 0), 'rgba(217,139,0,0.85)', [6,4]);
        drawRay(az + Number(u.bearing_offset_deg || 0), 'rgba(0,137,123,0.95)', []);
        ctx.font = '600 12px sans-serif';
        const lbl = u.band + ' Δbearing ' + fmtDeg(u.bearing_delta_deg) + ' Δphase ' + fmtDeg(u.phase_delta_deg);
        ctx.lineWidth = 3; ctx.strokeStyle = 'rgba(255,255,255,0.9)';
        ctx.strokeText(lbl, tx(a.x)+22, ty(a.y)+36);
        ctx.fillStyle = '#00695c'; ctx.fillText(lbl, tx(a.x)+22, ty(a.y)+36);
      }
    }
    if (probePos) {
      ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 7; ctx.beginPath(); ctx.arc(tx(probePos.x),ty(probePos.y),12,0,Math.PI*2); ctx.stroke();
      ctx.strokeStyle = '#7b61ff'; ctx.lineWidth = 4; ctx.beginPath(); ctx.arc(tx(probePos.x),ty(probePos.y),12,0,Math.PI*2); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(tx(probePos.x)-20,ty(probePos.y)); ctx.lineTo(tx(probePos.x)+20,ty(probePos.y));
      ctx.moveTo(tx(probePos.x),ty(probePos.y)-20); ctx.lineTo(tx(probePos.x),ty(probePos.y)+20); ctx.stroke();
    }
    for (const bv of locateBearings) {
      if (!bv || bv.floor !== fp.floor || !Array.isArray(bv.rays_deg)) continue;
      const ax = tx(bv.x), ay = ty(bv.y);
      const len = Math.hypot(c.width, c.height) * 0.9;
      const sigma = Math.max(3, Math.min(60, Number(bv.sigma_deg) || 10));
      for (const ray of bv.rays_deg) {
        const a = ray * Math.PI / 180;
        const dx = Math.sin(a), dy = -Math.cos(a);
        const a0 = (ray - sigma) * Math.PI / 180;
        const a1 = (ray + sigma) * Math.PI / 180;
        const rWedge = 85;
        ctx.fillStyle = 'rgba(0,137,123,0.14)';
        ctx.beginPath();
        ctx.moveTo(ax, ay);
        ctx.lineTo(ax + Math.sin(a0) * rWedge, ay - Math.cos(a0) * rWedge);
        ctx.arc(ax, ay, rWedge, a0 - Math.PI / 2, a1 - Math.PI / 2);
        ctx.closePath();
        ctx.fill();
        ctx.strokeStyle = 'rgba(0,137,123,0.85)';
        ctx.lineWidth = 2;
        ctx.setLineDash([9, 6]);
        ctx.beginPath(); ctx.moveTo(ax, ay); ctx.lineTo(ax + dx * len, ay + dy * len); ctx.stroke();
        ctx.setLineDash([]);
      }
      ctx.fillStyle = '#00695c';
      ctx.beginPath(); ctx.arc(ax, ay, 4, 0, Math.PI * 2); ctx.fill();
      ctx.font = '600 12px sans-serif';
      const lbl = (bv.method || 'csi').toUpperCase() + ' ±' + Math.round(sigma) + '°';
      ctx.lineWidth = 3; ctx.strokeStyle = 'rgba(255,255,255,0.9)';
      ctx.strokeText(lbl, ax + 12, ay + 18);
      ctx.fillStyle = '#00695c'; ctx.fillText(lbl, ax + 12, ay + 18);
    }
    if (locateFix && locateFix.floor === fp.floor) {
      const r = Math.max(8, locateFix.radius_mm * scale);
      ctx.fillStyle = 'rgba(173,20,87,0.18)';
      ctx.strokeStyle = '#ad1457';
      ctx.lineWidth = 2;
      if (locateFix.region && locateFix.region.length) {
        ctx.beginPath();
        for (const poly of locateFix.region) {
          if (!poly || poly.length < 3) continue;
          ctx.moveTo(tx(poly[0][0]), ty(poly[0][1]));
          for (let i = 1; i < poly.length; i++) ctx.lineTo(tx(poly[i][0]), ty(poly[i][1]));
          ctx.closePath();
        }
        ctx.fill('evenodd');
        ctx.stroke();
      } else {
        ctx.beginPath(); ctx.arc(tx(locateFix.x),ty(locateFix.y),r,0,Math.PI*2); ctx.fill();
        ctx.setLineDash([6,4]);
        ctx.beginPath(); ctx.arc(tx(locateFix.x),ty(locateFix.y),r,0,Math.PI*2); ctx.stroke();
        ctx.setLineDash([]);
      }
      ctx.fillStyle = '#ad1457'; ctx.beginPath(); ctx.arc(tx(locateFix.x),ty(locateFix.y),5,0,Math.PI*2); ctx.fill();
      const lbl = (locateFix.mac || 'client') + (locateFix.region ? ' (wall-aware)' : ' ±' + Math.round(locateFix.radius_mm) + ' mm');
      ctx.font = '600 13px sans-serif';
      ctx.lineWidth = 4; ctx.strokeStyle = 'rgba(255,255,255,0.9)'; ctx.strokeText(lbl, tx(locateFix.x)+10, ty(locateFix.y)-r-6);
      ctx.fillStyle = '#102a43'; ctx.fillText(lbl, tx(locateFix.x)+10, ty(locateFix.y)-r-6);
    }
  };
  if (fp.background || fp.image_svg) {
    const key = fp.floor + '|' + (fp.background || (fp.image_svg ? fp.image_svg.length : ''));
    drawFloor.bgCache = drawFloor.bgCache || {};
    let entry = drawFloor.bgCache[key];
    const paint = (img) => {
      if (drawFloor.token !== token) return;
      ctx.drawImage(img, pad, pad, fp.width_mm * scale, fp.height_mm * scale);
      overlay();
    };
    if (!entry) {
      const img = new Image();
      entry = { img, ready: false, waiters: [] };
      img.onload = () => { entry.ready = true; const ws = entry.waiters; entry.waiters = []; ws.forEach(fn => fn()); };
      img.onerror = () => { entry.ready = 'error'; const ws = entry.waiters; entry.waiters = []; ws.forEach(fn => fn()); };
      img.src = '/v1/ui/floorplans/' + encodeURIComponent(fp.floor) + '/background';
      drawFloor.bgCache[key] = entry;
    }
    if (entry.ready === true) paint(entry.img);
    else if (entry.ready === 'error') { if (drawFloor.token === token) overlay(); }
    else entry.waiters.push(() => { if (drawFloor.token === token) { if (entry.ready === true) paint(entry.img); else overlay(); } });
  } else {
    overlay();
  }
}
function wallDistancePx(w, px, py, t) {
  const ax = t.pad + w.start.x * t.scale, ay = t.pad + w.start.y * t.scale;
  const bx = t.pad + w.end.x * t.scale, by = t.pad + w.end.y * t.scale;
  const vx = bx - ax, vy = by - ay;
  const len2 = vx * vx + vy * vy;
  const u = len2 > 1e-12 ? Math.max(0, Math.min(1, ((px - ax) * vx + (py - ay) * vy) / len2)) : 0;
  return Math.hypot(px - (ax + u * vx), py - (ay + u * vy));
}
function apAtCanvasPoint(fp, px, py, t) {
  let best = null, bd = 24;
  for (const p of (fp.ap_placements || [])) {
    const d = Math.hypot(px - (t.pad + p.x * t.scale), py - (t.pad + p.y * t.scale));
    if (d < bd) { bd = d; best = p; }
  }
  return best;
}
function wallAtCanvasPoint(fp, px, py, t) {
  let best = null, bd = 14;
  for (const w of (fp.walls || [])) {
    const d = wallDistancePx(w, px, py, t);
    if (d < bd) { bd = d; best = w; }
  }
  return best;
}
function wallEndpointAtCanvasPoint(fp, px, py, t) {
  let best = null, bd = 14;
  for (const w of (fp.walls || [])) {
    for (const end of ['start', 'end']) {
      const p = w[end];
      const d = Math.hypot(px - (t.pad + p.x * t.scale), py - (t.pad + p.y * t.scale));
      if (d < bd) { bd = d; best = { wall: w, end }; }
    }
  }
  return best;
}
$('fp-canvas').addEventListener('mousedown', ev => {
  if (!fpEditMode || !currentFloor || dragTarget) return;
  if (measureMode || drawWallMode || areaDrawMode || placeApMode || moveApMode || probeMode) return;
  const fp = drawFloor.current || floors.find(f=>f.floor===currentFloor); if (!fp) return;
  const rect = $('fp-canvas').getBoundingClientRect();
  const px = (ev.clientX-rect.left) * ($('fp-canvas').width/rect.width);
  const py = (ev.clientY-rect.top) * ($('fp-canvas').height/rect.height);
  const t = drawFloor.transform; if (!t) return;
  if (fpStep === 'aps') {
    const hitAp = apAtCanvasPoint(fp, px, py, t);
    if (hitAp) {
      selectedAp = hitAp.ap; selectedWallId = null; selectedAreaName = null;
      dragTarget = { kind: 'ap', ap: hitAp.ap };
      updateFpStepUi();
      renderApInspector(fp);
      ev.preventDefault();
    }
    return;
  }
  if (fpStep === 'areas') {
    const grab = 12 / t.scale;
    let best = null;
    for (const poly of (fp.areas || [])) {
      (poly.points || []).forEach((p, index) => {
        const d = Math.hypot(p.x - (px-t.pad)/t.scale, p.y - (py-t.pad)/t.scale);
        if (d < grab && (!best || d < best.d)) best = { d, area: poly.area, index, x: p.x, y: p.y };
      });
    }
    if (best) {
      selectedAreaName = best.area; selectedWallId = null; selectedAp = null;
      dragTarget = { kind: 'vertex', area: best.area, index: best.index };
      updateFpStepUi();
      renderAreaInspector(fp);
      ev.preventDefault();
    }
    return;
  }
  if (fpStep === 'walls') {
    const ep = wallEndpointAtCanvasPoint(fp, px, py, t);
    if (ep) {
      selectedWallId = ep.wall.id; selectedAp = null; selectedAreaName = null;
      dragTarget = { kind: 'wall_endpoint', id: ep.wall.id, end: ep.end };
      updateFpStepUi();
      renderWallInspector(fp);
      ev.preventDefault();
      return;
    }
    const hit = wallAtCanvasPoint(fp, px, py, t);
    if (hit) {
      selectedWallId = hit.id; selectedAp = null; selectedAreaName = null;
      dragTarget = {
        kind: 'wall', id: hit.id,
        startX: hit.start.x, startY: hit.start.y,
        endX: hit.end.x, endY: hit.end.y,
        downX: (px - t.pad) / t.scale, downY: (py - t.pad) / t.scale,
      };
      updateFpStepUi();
      renderWallInspector(fp);
      ev.preventDefault();
    }
  }
});
$('fp-canvas').addEventListener('mousemove', ev => {
  if (!fpEditMode || !dragTarget) return;
  const fp = drawFloor.current; if (!fp) return;
  const rect = $('fp-canvas').getBoundingClientRect();
  const px = (ev.clientX-rect.left) * ($('fp-canvas').width/rect.width);
  const py = (ev.clientY-rect.top) * ($('fp-canvas').height/rect.height);
  const t = drawFloor.transform; if (!t) return;
  const pos = { x: Math.max(0, Math.min(fp.width_mm,(px-t.pad)/t.scale)), y: Math.max(0, Math.min(fp.height_mm,(py-t.pad)/t.scale)) };
  if (dragTarget.kind === 'vertex') {
    const poly = (fp.areas || []).find(a => a.area === dragTarget.area);
    if (poly && poly.points[dragTarget.index]) {
      poly.points[dragTarget.index] = pos;
      drawFloor(fp);
    }
  } else if (dragTarget.kind === 'ap') {
    const p = (fp.ap_placements || []).find(x => x.ap === dragTarget.ap);
    if (p) { p.x = pos.x; p.y = pos.y; drawFloor(fp); }
  } else if (dragTarget.kind === 'wall_endpoint') {
    const w = (fp.walls || []).find(x => x.id === dragTarget.id);
    if (w) { w[dragTarget.end] = pos; drawFloor(fp); }
  } else if (dragTarget.kind === 'wall') {
    const w = (fp.walls || []).find(x => x.id === dragTarget.id);
    if (w) {
      const dx = pos.x - dragTarget.downX, dy = pos.y - dragTarget.downY;
      w.start = { x: Math.max(0, Math.min(fp.width_mm, dragTarget.startX + dx)), y: Math.max(0, Math.min(fp.height_mm, dragTarget.startY + dy)) };
      w.end = { x: Math.max(0, Math.min(fp.width_mm, dragTarget.endX + dx)), y: Math.max(0, Math.min(fp.height_mm, dragTarget.endY + dy)) };
      drawFloor(fp);
    }
  }
});
window.addEventListener('mouseup', ev => {
  if (!dragTarget) return;
  const target = dragTarget; dragTarget = null;
  const fp = drawFloor.current; if (!fp) return;
  if (target.kind === 'ap') {
    const p = (fp.ap_placements || []).find(x => x.ap === target.ap);
    if (!p) return;
    const az = p.azimuth_deg != null ? p.azimuth_deg : (p.facing_deg != null ? p.facing_deg : 0);
    const elv = p.elevation_deg != null ? p.elevation_deg : -90;
    const body = { x: Math.round(p.x), y: Math.round(p.y), height_mm: Math.round(p.height_mm), antenna_profile: p.antenna_profile || null,
      azimuth_deg: az, elevation_deg: elv, tx_power_dbm: p.tx_power_dbm,
      antenna_gain_dbi: p.antenna_gain_dbi != null ? p.antenna_gain_dbi : 3 };
    api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/aps/'+encodeURIComponent(target.ap),
      { method:'POST', body:JSON.stringify(body) })
      .then(async ()=>{ status('AP '+target.ap+' moved'); await loadFloorData(); refreshPendingBadge(); })
      .catch(e=>{ status(e.message,'bad'); loadFloorData(); });
  } else if (target.kind === 'vertex') {
    const poly = (fp.areas || []).find(a => a.area === target.area);
    if (!poly) return;
    const pts = poly.points.map(p => [Math.round(p.x), Math.round(p.y)]);
    api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/areas',
      { method:'POST', body:JSON.stringify({ area: target.area, points: pts }) })
      .then(async ()=>{ status('boundary of '+target.area+' moved'); await loadFloorData(); refreshPendingBadge(); })
      .catch(e=>{ status(e.message,'bad'); loadFloorData(); });
  } else if (target.kind === 'wall_endpoint' || target.kind === 'wall') {
    const w = (fp.walls || []).find(x => x.id === target.id);
    if (!w) return;
    const body = {
      start: { x: Math.round(w.start.x), y: Math.round(w.start.y) },
      end: { x: Math.round(w.end.x), y: Math.round(w.end.y) },
    };
    api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/walls/'+encodeURIComponent(target.id),
      { method:'POST', body:JSON.stringify(body) })
      .then(async ()=>{ status('wall '+target.id+' moved'); await loadFloorData(); refreshPendingBadge(); })
      .catch(e=>{ status(e.message,'bad'); loadFloorData(); });
  }
});
$('fp-canvas').addEventListener('click', ev => {
  if (!currentFloor) return;
  const fp = drawFloor.current || floors.find(f=>f.floor===currentFloor); if (!fp) return;
  const rect = $('fp-canvas').getBoundingClientRect();
  const px = (ev.clientX-rect.left) * ($('fp-canvas').width/rect.width);
  const py = (ev.clientY-rect.top) * ($('fp-canvas').height/rect.height);
  const t = drawFloor.transform; if (!t) return;
  const pos = {x:Math.max(0,Math.min(fp.width_mm,(px-t.pad)/t.scale)), y:Math.max(0,Math.min(fp.height_mm,(py-t.pad)/t.scale))};
  if (measureMode) {
    measurePts.push(pos); drawFloor(fp);
    if (measurePts.length === 2) {
      const km = prompt('Real distance between the two points in millimetres:', '1000');
      const p1 = measurePts[0], p2 = measurePts[1]; measurePts = []; measureMode = false;
      updateModeButtons();
      if (km && +km > 0) {
        api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/scale', {method:'POST', body:JSON.stringify({p1, p2, known_mm:+km})})
          .then(()=>selectFloor(currentFloor)).then(()=>refreshPendingBadge()).catch(e=>status(e.message,'bad'));
      } else { drawFloor(fp); updateFpHint(); }
    }
    return;
  }
  if (drawWallMode) {
    wallPts.push(pos); drawFloor(fp);
    if (wallPts.length === 2) {
      const start = wallPts[0], end = wallPts[1]; wallPts = []; drawWallMode = false;
      updateModeButtons();
      const body = {id:'',start:{x:Math.round(start.x),y:Math.round(start.y)},end:{x:Math.round(end.x),y:Math.round(end.y)},profile:null,attenuation_db:null};
      api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/walls', {method:'POST', body:JSON.stringify(body)})
        .then(()=>selectFloor(currentFloor)).then(()=>refreshPendingBadge()).catch(e=>status(e.message,'bad'));
    }
    return;
  }
  if (moveApMode) { moveApOnPlan(pos); return; }
  if (placeApMode) { placeApAt(pos); return; }
  if (probeMode) { probeAt(pos); return; }
  if (areaDrawMode) {
    // Double click finishes the polygon; a plain click appends a vertex.
    if (ev.detail >= 2) {
      if (areaDraft.length >= 3) {
        const name = ($('fp-area-polygon-select')||{}).value;
        const pts = areaDraft.map(p => [Math.round(p.x), Math.round(p.y)]);
        areaDraft = []; areaDrawMode = false;
        updateModeButtons(); updateFpHint();
        api('/v1/ui/floorplans/'+encodeURIComponent(currentFloor)+'/areas', {method:'POST', body:JSON.stringify({area:name, points:pts})})
          .then(()=>{ setPlanMsg('boundary for area ' + name + ' saved (geometry only; use Assign to stage memberships)'); return loadFloorData(); }).then(()=>refreshPendingBadge())
          .catch(e=>{ status(e.message,'bad'); const fp2 = floors.find(f=>f.floor===currentFloor); if (fp2) drawFloor(fp2); });
      } else {
        status('need at least 3 points for an area','bad');
        areaDraft = []; areaDrawMode = false;
        updateModeButtons(); updateFpHint();
        drawFloor(fp);
      }
    } else {
      areaDraft.push(pos); drawFloor(fp);
      const fpLive = floors.find(f=>f.floor===currentFloor);
      if (fpLive) renderAreaInspector({...fpLive, areas: fp.areas || []});
    }
    return;
  }
  const hitAp = apAtCanvasPoint(fp, px, py, t);
  if (hitAp) {
    selectedAp = hitAp.ap;
    selectedWallId = null;
    selectedAreaName = null;
    focusFpStep('aps');
    renderApInspector(fp);
    renderWallInspector(fp);
    renderAreaInspector(fp);
    updateFpStepUi();
    drawFloor(fp);
    status('AP ' + hitAp.ap + ' selected');
    return;
  }
  const hit = wallAtCanvasPoint(fp, px, py, t);
  if (hit) {
    selectedWallId = hit.id;
    selectedAp = null;
    selectedAreaName = null;
    focusFpStep('walls');
    renderWallInspector(fp);
    renderApInspector(fp);
    renderAreaInspector(fp);
    updateFpStepUi();
    drawFloor(fp);
    status('wall ' + hit.id + ' selected');
    return;
  }
  const hitArea = areaAtCanvasPoint(fp, px, py, t);
  if (hitArea) {
    selectedAreaName = hitArea.area;
    selectedWallId = null;
    selectedAp = null;
    focusFpStep('areas');
    renderAreaInspector(fp);
    renderWallInspector(fp);
    renderApInspector(fp);
    updateFpStepUi();
    drawFloor(fp);
    status('area ' + hitArea.area + ' selected');
    return;
  }
  if (selectedWallId || selectedAp || selectedAreaName) {
    selectedWallId = null;
    selectedAp = null;
    selectedAreaName = null;
    renderWallInspector(fp);
    renderApInspector(fp);
    renderAreaInspector(fp);
    updateFpStepUi();
    drawFloor(fp);
  }
});

function loadProfileEditor() {
  currentWallProfile = $('wp-select').value;
  const p = profiles.find(x=>x.name===currentWallProfile);
  $('wp-json').value = p ? JSON.stringify(p,null,2) : '';
}
function newProfile() { currentWallProfile=''; $('wp-select').value=''; $('wp-json').value = JSON.stringify({name:'new_profile',description:'',layers:[{material:'gypsum',thickness_m:0.0125}]},null,2); }
async function saveProfile() {
  let p; try { p = JSON.parse($('wp-json').value); } catch(e) { return status('invalid JSON: '+e.message,'bad'); }
  const name = (p.name||'').trim(); if (!name) return status('profile name required','bad');
  try { await api('/v1/ui/wall-profiles/'+encodeURIComponent(name), {method:'POST', body:JSON.stringify(p)}); currentWallProfile=name; await loadFloorData(); status('profile saved'); }
  catch(e) { status(e.message,'bad'); }
}
async function resetProfile() {
  if (!currentWallProfile) return;
  try { await api('/v1/ui/wall-profiles/'+encodeURIComponent(currentWallProfile), {method:'DELETE'}); await loadFloorData(); status('profile reset to built-in'); }
  catch(e) { status(e.message,'bad'); }
}

async function simulateFloor() {
  if (!currentFloor) return status('select a floor','bad');
  const overlayAp = $('rf-ap-overlay').value || null;
  const body = {floor:currentFloor, band:$('rf-band').value, step_m:+$('rf-step').value, threshold_dbm:+$('rf-threshold').value, ap:overlayAp};
  try {
    stopSimAnimation(); stopWaveAnimation();
    const [sim, wave] = await Promise.all([
      api('/v1/ui/rf/simulate', {method:'POST', body:JSON.stringify(body)}),
      api('/v1/ui/rf/wave', {method:'POST', body:JSON.stringify(body)}).catch(() => null),
    ]);
    simData = sim;
    // RF output is in metres; the floorplan UI works in millimetres.
    if (simData.points) simData.points.forEach(p => { p.x *= 1000; p.y *= 1000; });
    const fp = floors.find(f=>f.floor===currentFloor);
    const pct = simData.total_cells ? (100 * simData.covered_cells / simData.total_cells).toFixed(1) : '0.0';
    const localAps = apInputs.filter(a => a.floor === currentFloor && a.band === $('rf-band').value);
    $('rf-legend').classList.remove('hidden');
    let summary = simData.method+' · '+Number(simData.frequency_mhz ?? 0).toFixed(0)+' MHz · grid '+simData.cols+'×'+simData.rows+' @ '+simData.step_m+' m · '+simData.solver_iterations+' time steps · '+pct+'% covered · '+simData.blind_cells+' blind cells below '+simData.threshold_dbm+' dBm'+(overlayAp ? ' · overlay '+overlayAp : ' · best signal');
    if (!localAps.length) summary = 'No APs placed on this floor for band ' + $('rf-band').value + ' · ' + summary;
    $('rf-summary').textContent = summary + ' · time-domain wave 0–100 ns';
    $('fp-hint').textContent = 'Simulation: '+simData.covered_cells+'/'+simData.total_cells+' cells covered, '+simData.blind_cells+' blind cells at '+simData.threshold_dbm+' dBm.';
    if (!startWaveAnimation(fp, wave)) {
      startSimAnimation(fp);
      if (!simAnim) drawFloor(fp);
    }
    status('simulated');
  } catch(e) { status(e.message,'bad'); }
}

async function loadChannelHistory() {
  const el = $('rf-channel-history');
  if (!el) return;
  const days = Math.max(1, Math.min(30, +($('rf-history-days') ? $('rf-history-days').value : 7) || 7));
  try {
    const r = await api('/v1/ui/rf/channel-history?days=' + days);
    if (!r.telemetry_available) { el.textContent = 'Telemetry backend not configured.'; return; }
    const rows = r.channels || [];
    if (!rows.length) { el.textContent = 'No long-term channel observations available.'; return; }
    const tableEl = mk('table');
    tableEl.appendChild(mk('thead', null, mk('tr', null, ['AP / host','Band','Channel','Noise dBm','Not-ours %','Samples'].map(h => mk('th', null, h)))));
    const tbody = mk('tbody');
    rows.forEach(c => tbody.appendChild(mk('tr', null,
      mk('td', null, c.host || '-'), mk('td', null, c.band), mk('td', null, c.channel),
      mk('td', null, c.noise_dbm != null ? c.noise_dbm.toFixed(1) : '-'),
      mk('td', null, c.not_ours_util_pct != null ? c.not_ours_util_pct.toFixed(1) : '-'),
      mk('td', null, Math.max(c.noise_samples || 0, c.airtime_samples || 0)))));
    tableEl.appendChild(tbody);
    el.replaceChildren(tableEl);
  } catch(e) { el.textContent = 'History failed: ' + e.message; }
}
async function planRf() {
  const body = {step_m:+$('rf-step').value, threshold_dbm:+$('rf-threshold').value,
    history_days: Math.max(1, Math.min(30, +($('rf-history-days') ? $('rf-history-days').value : 7) || 7))};
  const r1 = $('rf-plan-result'), r2 = $('rf-plan-result2');
  const btns = [...document.querySelectorAll('[data-action="plan-rf"]')];
  btns.forEach(b => { b.disabled = true; });
  if (r1) r1.textContent = 'Computing channel / TX-power plan…';
  if (r2) r2.textContent = 'Computing channel / TX-power plan…';
  status('computing RF plan…');
  try {
    lastPlan = await api('/v1/ui/rf/plan', {method:'POST', body:JSON.stringify(body)});
    renderPlan();
    loadChannelHistory();
    status('plan ready');
    if (r1 && r1.scrollIntoView) r1.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } catch(e) {
    status(e.message,'bad');
    if (r1) r1.textContent = 'Plan failed: ' + e.message;
    if (r2) r2.textContent = 'Plan failed: ' + e.message;
  } finally {
    btns.forEach(b => { b.disabled = false; });
  }
}
function renderPlan() {
  if (!lastPlan) return;
  const p = lastPlan, s = p.summary;
  const nodes = [mk('div', null, 'Coverage '+Number(s.covered_pct_before ?? 0).toFixed(1)+'% → '+Number(s.covered_pct_after ?? 0).toFixed(1)+'%, blind cells '+s.blind_cells_before+' → '+s.blind_cells_after+', overlapping pairs '+s.overlapping_pairs_before+' → '+s.overlapping_pairs_after)];
  if (!p.changes.length) {
    nodes.push(mk('div', { class: 'ok' }, 'No channel/TX-power changes recommended.'));
  } else {
    nodes.push(mk('div', { class: 'muted' }, 'Edit channel or TX power before writing the candidate configuration.'));
    const tableEl = mk('table');
    tableEl.appendChild(mk('thead', null, mk('tr', null, ['AP','Band / width','Floor','Channel','TX dBm','Long-term noise','Not-ours','Reason'].map(h => mk('th', null, h)))));
    const tbody = mk('tbody');
    p.changes.forEach(c => {
      const widthLabel = c.htmode || (c.channel_width_mhz ? c.channel_width_mhz + ' MHz' : '');
      const bandLabel = c.band + (widthLabel ? ' · ' + widthLabel : '');
      tbody.appendChild(mk('tr', null,
        mk('td', null, c.ap), mk('td', null, bandLabel), mk('td', null, c.floor),
        mk('td', null, mk('input', { type: 'number', class: 'w70', min: '1', max: '233', value: c.recommended_channel,
          'data-plan-field': 'channel', 'data-ap': c.ap, 'data-band': c.band })),
        mk('td', null, mk('input', { type: 'number', class: 'w70', min: '0', max: '33', step: '1', value: Math.round(c.recommended_txpower_dbm),
          'data-plan-field': 'txpower', 'data-ap': c.ap, 'data-band': c.band })),
        mk('td', null, c.long_term_noise_dbm != null ? c.long_term_noise_dbm.toFixed(1) + ' dBm' : '-'),
        mk('td', null, c.long_term_not_ours_util_pct != null ? c.long_term_not_ours_util_pct.toFixed(1) + '%' : '-'),
        mk('td', null, c.reason)));
    });
    tableEl.appendChild(tbody);
    nodes.push(tableEl);
    nodes.push(mk('button', { class: 'primary', 'data-action': 'apply-plan' }, 'Approve & write candidate'));
  }
  const nodes2 = nodes.map(n => n.cloneNode(true));
  $('rf-plan-result').replaceChildren(...nodes);
  $('rf-plan-result2').replaceChildren(...nodes2);
}
function showPendingDiff(diff) {
  const d = (diff || '').trim();
  document.querySelectorAll('[data-pending-diff]').forEach(el => {
    el.replaceChildren(d ? mk('pre', { class: 'mono' }, d) : mk('div', { class: 'muted' }, 'No pending configuration changes.'));
  });
  document.querySelectorAll('[data-pending-diff-global]').forEach(el => {
    el.replaceChildren(d ? mk('pre', { class: 'mono' }, d) : mk('div', { class: 'muted' }, 'No pending configuration changes.'));
  });
  document.querySelectorAll('[data-commit-controls]').forEach(el => el.classList.toggle('hidden', !d));
  document.querySelectorAll('[data-commit-controls-global]').forEach(el => el.classList.toggle('hidden', !d));
  document.querySelectorAll('[data-action="commit-candidate"], [data-action="discard-candidate"]').forEach(el => { el.disabled = !d; });
}
function openPendingPanel() {
  const el = $('pending-panel');
  if (el) el.classList.remove('hidden');
  reviewCommit();
}
function closePendingPanel() {
  const el = $('pending-panel');
  if (el) el.classList.add('hidden');
}
async function reviewCommit() {
  try {
    const r = await api('/v1/ui/config/diff');
    showPendingDiff(r.diff || '');
    refreshPendingBadge(true);
    status('pending changes loaded');
  } catch(e) { status(e.message,'bad'); }
}
async function discardCandidate() {
  if (!window.confirm('Discard all pending configuration changes?')) return;
  try {
    await api('/v1/ui/config/discard', {method:'POST', body:JSON.stringify({})});
    showPendingDiff('');
    closePendingPanel();
    document.querySelectorAll('[data-commit-comment]').forEach(el => { el.value = ''; });
    status('candidate discarded');
    refreshPendingBadge(true);
  } catch(e) { status(e.message,'bad'); }
}
async function commitCandidate() {
  let comment = '';
  document.querySelectorAll('[data-commit-comment]').forEach(el => { if (!comment && el.value.trim()) comment = el.value.trim(); });
  try {
    const r = await api('/v1/ui/config/commit', {method:'POST', body:JSON.stringify({confirm:true, comment: comment || null})});
    showPendingDiff('');
    closePendingPanel();
    document.querySelectorAll('[data-commit-comment]').forEach(el => { el.value = ''; });
    status('candidate committed');
    refreshPendingBadge(true);
    const pre = mk('pre', null, r.status || 'committed');
    $('rf-plan-result').appendChild(pre);
    $('rf-plan-result2').appendChild(pre.cloneNode(true));
  } catch(e) { status(e.message,'bad'); }
}
async function applyPlan() {
  if (!lastPlan) return;
  try {
    const r = await api('/v1/ui/rf/apply', {method:'POST', body:JSON.stringify({plan:lastPlan, approve:true})});
    lastPlan = null;
    for (const id of ['rf-plan-result', 'rf-plan-result2']) {
      const el = $(id);
      if (el) el.replaceChildren(mk('div', { class: 'muted' }, 'No plan yet.'));
    }
    status('candidate updated');
    showPendingDiff(r.diff || '');
    refreshPendingBadge(true);
  } catch(e) { status(e.message,'bad'); }
}

function renderAreaControls() {
  refreshAreaPolygonSelect();
}
function refreshAreaPolygonSelect() {
  const sel = $('fp-area-polygon-select');
  if (!sel) return;
  const current = sel.value;
  sel.replaceChildren(...areas.map(a => mk('option', { value: a.name }, a.name + (a.aps && a.aps.length ? ' (' + a.aps.length + ')' : ''))));
  if (current && areas.some(a => a.name === current)) sel.value = current;
  else if (selectedAreaName && areas.some(a => a.name === selectedAreaName)) sel.value = selectedAreaName;
}
function loadAreaEditor(name) {
  const sel = $('fp-area-polygon-select');
  const areaName = name || (sel ? sel.value : '');
  selectedAreaName = areaName || null;
  const def = areas.find(a => a.name === areaName);
  if ($('fp-area-name')) $('fp-area-name').value = areaName || '';
  if ($('fp-area-desc')) $('fp-area-desc').value = (def && def.description) || '';
  const fp = floors.find(f => f.floor === currentFloor);
  if (fp) { renderAreaInspector(fp); drawFloor(fp); }
  updateFpStepUi();
}
function newAreaEditor() {
  selectedAreaName = null;
  if ($('fp-area-name')) $('fp-area-name').value = '';
  if ($('fp-area-desc')) $('fp-area-desc').value = '';
  setPlanMsg('Enter a name and description, then Save area.');
  const fp = floors.find(f => f.floor === currentFloor);
  if (fp) { renderAreaInspector(fp); drawFloor(fp); }
}
async function saveArea() {
  if (!fpEditMode) { setPlanMsg('Click Edit floorplan to modify.', true); return; }
  const name = ($('fp-area-name').value || '').trim();
  if (!name) return setPlanMsg('Enter an area name.', true);
  try {
    await api('/v1/ui/areas/' + encodeURIComponent(name), {method:'POST', body:JSON.stringify({description: ($('fp-area-desc').value || '').trim() || null})});
    selectedAreaName = name;
    setPlanMsg('area ' + name + ' saved to candidate config');
    await loadFloorData();
    if ($('fp-area-polygon-select')) $('fp-area-polygon-select').value = name;
    loadAreaEditor(name);
    refreshPendingBadge();
  } catch(e) { setPlanMsg(e.message, true); status(e.message, 'bad'); }
}
async function deleteArea() {
  if (!fpEditMode) { setPlanMsg('Click Edit floorplan to modify.', true); return; }
  const name = ($('fp-area-name').value || '').trim() || ($('fp-area-polygon-select') ? $('fp-area-polygon-select').value : '');
  if (!name) return setPlanMsg('Select an area to remove.', true);
  try {
    await api('/v1/ui/areas/' + encodeURIComponent(name), {method:'DELETE'});
    selectedAreaName = null;
    setPlanMsg('area ' + name + ' removed (APs unassigned)');
    await loadFloorData();    refreshPendingBadge();
  } catch(e) { setPlanMsg(e.message, true); status(e.message, 'bad'); }
}
async function assignArea() {
  if (!fpEditMode) { setPlanMsg('Click Edit floorplan to modify.', true); return; }
  const sel = $('fp-ap-area');
  if (!sel || (!sel.dataset.ap && !selectedAp)) return;
  const ap = sel.dataset.ap || selectedAp;
  try {
    await api('/v1/ui/aps/' + encodeURIComponent(ap) + '/area', {method:'POST', body:JSON.stringify({area: sel.value})});
    status('area of ' + ap + ' set to ' + (sel.value || '(none)'));
    await loadFloorData();    refreshPendingBadge();
  } catch(e) { status(e.message, 'bad'); }
}

async function staAction(action, okMsg) {
  if (!activeSta) return;
  try {
    await api('/v1/ui/sta/' + encodeURIComponent(activeSta) + '/' + action, {method:'POST', body:'{}'});
    status(okMsg + ' ' + activeSta);
    await renderSta(activeSta);
  } catch(e) { status(e.message, 'bad'); }
}
async function kickSta() { await staAction('kick', 'kick requested for'); }
async function reauthSta() { await staAction('reauth', 'reauth requested for'); }
async function toggleBlacklistSta() {
  if (!activeSta) return;
  try {
    if (activeStaBlacklisted) {
      await api('/v1/ui/sta/' + encodeURIComponent(activeSta) + '/blacklist', {method:'DELETE', body:'{}'});
      status('removed from blacklist: ' + activeSta);
    } else {
      await api('/v1/ui/sta/' + encodeURIComponent(activeSta) + '/blacklist', {method:'POST', body:'{}'});
      status('blacklisted ' + activeSta);
    }
    await renderSta(activeSta);
    await loadBlacklist();
    refreshPendingBadge();
  } catch(e) { status(e.message, 'bad'); }
}
async function loadBlacklist() {
  const note = $('blacklist-note');
  try {
    const d = await api('/v1/ui/blacklist');
    const entries = d.entries || [];
    if (note) note.textContent = entries.length ? (entries.length + ' blacklisted') : 'no blacklisted clients';
    const rows = entries.map(e => [
      e.mac, e.reason || '-', e.added_by || '-',
      e.added_at_ms ? new Date(e.added_at_ms).toISOString() : '-',
      mk('button', {class:'danger', 'data-action':'unblacklist-mac', 'data-mac':e.mac}, 'Remove')
    ]);
    table($('blacklist-table'), ['MAC','Reason','Added by','Added at','Action'], rows, null, {maxRows: 500});
  } catch(e) { if (note) note.textContent = e.message; }
}
async function addBlacklist() {
  const macEl = $('blacklist-mac'), reasonEl = $('blacklist-reason');
  const mac = (macEl ? macEl.value : '').trim();
  if (!mac) { status('enter a MAC address', 'bad'); return; }
  try {
    await api('/v1/ui/sta/' + encodeURIComponent(mac) + '/blacklist', {method:'POST', body: JSON.stringify({reason: reasonEl ? reasonEl.value.trim() : ''})});
    if (macEl) macEl.value = '';
    if (reasonEl) reasonEl.value = '';
    status('blacklisted ' + mac);
    await loadBlacklist();
    refreshPendingBadge();
  } catch(e) { status(e.message, 'bad'); }
}
async function unblacklistMac(mac) {
  try {
    await api('/v1/ui/sta/' + encodeURIComponent(mac) + '/blacklist', {method:'DELETE', body:'{}'});
    status('removed from blacklist: ' + mac);
    await loadBlacklist();
    refreshPendingBadge();
    if (activeSta && activeSta.toLowerCase() === String(mac).toLowerCase()) await renderSta(activeSta);
  } catch(e) { status(e.message, 'bad'); }
}
let locatePollTimer = null;
function renderLocateRows(rows) {
  const el = $('fp-locate-obs');
  const wrap = $('fp-locate-obs-wrap');
  const empty = $('fp-locate-obs-empty');
  if (!el || !wrap || !empty) return;
  rows = Array.isArray(rows) ? rows : [];
  if (!rows.length) {
    wrap.classList.add('hidden');
    empty.classList.remove('hidden');
    return;
  }
  empty.classList.add('hidden');
  wrap.classList.remove('hidden');
  const fmt = (v, digits=1) => v == null || !Number.isFinite(Number(v)) ? '-' : Number(v).toFixed(digits);
  const data = rows.map(a => {
    const range = a.range_m != null
      ? fmt(a.range_m, 2) + ' m' + (a.range_error_m != null ? ' ±' + fmt(a.range_error_m, 2) : '') +
        (a.range_method ? ' (' + a.range_method + ')' : '')
      : '-';
    const rays = Array.isArray(a.bearing_rays_deg) && a.bearing_rays_deg.length
      ? a.bearing_rays_deg.map(d => Math.round(d) + '°').join(' / ') +
        ' ±' + Math.round(Number(a.bearing_sigma_deg) || 0) + '°' +
        (a.bearing_method ? ' (' + a.bearing_method + ')' : '')
      : '-';
    return [
      (a.ap || a.bssid || '-') + (a.ap && a.bssid ? '\n' + a.bssid : ''),
      a.floor || '-',
      range,
      a.client_rssi_dbm != null ? fmt(a.client_rssi_dbm) + ' dBm' : '-',
      a.ap_rssi_dbm != null ? fmt(a.ap_rssi_dbm) + ' dBm' : '-',
      rays,
    ];
  });
  table(el, ['AP', 'Floor', 'Range', 'Client RSSI (AP→STA)', 'AP RSSI (STA→AP)', 'Bearing vectors'], data, null, {maxRows: 64});
}

async function locateSta(mac) {
  const target = mac || activeSta || ($('fp-locate-client') ? $('fp-locate-client').value : '');
  if (!target) { status('select a client to locate', 'bad'); return; }
  activeSta = target;
  if (locatePollTimer) { clearTimeout(locatePollTimer); locatePollTimer = null; }
  locateFix = null;
  locateBearings = [];
  locateFocusFloor = null;
  renderLocateRows([]);
  updateLocateNote();
  try {
    await api('/v1/ui/locate/' + encodeURIComponent(target), {method:'POST', body:'{}'});
    status('locating ' + target + ' — beacon-table request sent, waiting for reports…');
    locateStaPoll(target);
  } catch(e) { status(e.message,'bad'); }
}
async function locateStaPoll(mac) {
  const target = mac || activeSta;
  if (!target) return;
  try {
    const r = await api('/v1/ui/locate/' + encodeURIComponent(target));
    locateBearings = Array.isArray(r.bearing_vectors) ? r.bearing_vectors : [];
    renderLocateRows(r.anchor_rows || []);
    if (r.fix && r.fix.floor) {
      const region = r.fix.region ? r.fix.region.map(poly => poly.map(p => [p[0] * 1000, p[1] * 1000])) : null;
      locateFix = { mac: target, floor: r.fix.floor, x: r.fix.x * 1000, y: r.fix.y * 1000, radius_mm: r.fix.radius_m * 1000, coarse: !!r.coarse, region, wall_aware: !!r.fix.wall_aware };
      locateFocusFloor = r.fix.floor;
      updateLocateNote();
      const coarseNote = r.coarse ? ' (serving AP location; client has no 11k beacon report)' : '';
      const bearingNote = locateBearings.length ? ' · ' + locateBearings.length + ' bearing' + (locateBearings.length === 1 ? '' : 's') : '';
      status('located on floor ' + r.fix.floor + ' ±' + Math.round(r.fix.radius_m * 1000) + ' mm' + bearingNote + coarseNote);
      const fp = floors.find(f=>f.floor===r.fix.floor);
      if (!$('tab-floorplan').classList.contains('hidden')) {
        if (fp && currentFloor === r.fix.floor) drawFloor(fp);
        else selectFloor(r.fix.floor);
      } else {
        locateFocusFloor = r.fix.floor;
        goto('/floorplan/' + encodeURIComponent(r.fix.floor));
      }
    } else {
      status('locating ' + target + '… ' + (r.observed || 0) + ' beacon, ' + (r.ranges || 0) + ' range, ' + (r.bearings || 0) + ' bearing observations — waiting for AP report');
      locatePollTimer = setTimeout(() => locateStaPoll(target), 3000);
    }
  } catch(e) { /* keep the previous state; button can be pressed again */ }
}

document.addEventListener('click', ev => {
  const el = ev.target.closest('[data-action]');
  if (!el) return;
  const action = el.dataset.action;
  switch (action) {
    case 'logout': logout(); break;
    case 'login': login(); break;
    case 'load-overview': loadOverview(); break;
    case 'show-overview': goto('/overview'); break;
    case 'sta-back': goto('/clients'); break;
    case 'locate-sta': locateSta(); break;
    case 'locate-floor-client': {
      const sel = $('fp-locate-client');
      if (sel && sel.value) locateSta(sel.value);
      else status('select a client to locate', 'bad');
      break;
    }
    case 'verify-floorplan': {
      const fl = currentFloor || (floors[0] && floors[0].floor);
      if (!fl) { status('no floorplan selected', 'bad'); break; }
      stopFpVerifyPoll();
      setFpProgress('Verify floor (all bands) ' + fl + ': queuing location requests…', 0, 'warn');
      api('/v1/ui/floorplans/' + encodeURIComponent(fl) + '/verify', {method:'POST', body:'{}'})
        .then(r => {
          const n = (r.aps || []).length;
          const msg = 'Verify floor (all bands): queued on ' + n + ' AP(s) — waiting for bearing observations…';
          status(msg);
          const el = $('fp-verify-status');
          if (el) { el.textContent = msg; el.className = 'muted'; }
          if (n > 0) startFpVerifyPoll(fl);
          else { setFpProgress('No same-channel AP pairs on this floor to verify.', 0); stopFpVerifyPoll(); }
        })
        .catch(e => { status(e.message, 'bad'); setFpProgress('Verify failed: ' + e.message, 0, 'bad'); });
      break;
    }
    case 'stop-verify-floorplan': {
      stopFpVerifyPoll();
      status('stopped waiting for verify observations');
      break;
    }
    case 'set-calibration-channels': {
      const fl = currentFloor || (floors[0] && floors[0].floor);
      if (!fl) { status('no floorplan selected', 'bad'); break; }
      const ok = window.confirm(
        'DESTRUCTIVE: Place every radio on floor ' + fl + ' on calibration channels and 20 dBm?\n\n' +
        '2.4 GHz = channel 1 @ 20 dBm\n5 GHz = channel 36 @ 20 dBm\n6 GHz = channel 1 @ 20 dBm\n\n' +
        'All APs on this floor will share one channel and transmit power per band for calibration. ' +
        'Client traffic may be disrupted until the candidate configuration is reverted or committed. Continue?'
      );
      if (!ok) break;
      api('/v1/ui/floorplans/' + encodeURIComponent(fl) + '/calibration-channels', {method:'POST', body:JSON.stringify({confirm:true})})
        .then(r => {
          const n = (r.changes || []).length;
          const msg = 'calibration channels staged for ' + n + ' radio(s) on floor ' + fl + ' (2g=1, 5g=36, 6g=1, txpower=20 dBm)';
          status(msg);
          const el = $('fp-verify-status');
          if (el) { el.textContent = msg; el.className = 'warn'; }
          refreshPendingBadge(true);
        })
        .catch(e => status(e.message, 'bad'));
      break;
    }
    case 'calibrate-floorplan': {
      const fl = currentFloor || (floors[0] && floors[0].floor);
      if (!fl) { status('no floorplan selected', 'bad'); break; }
      stopFpVerifyPoll();
      api('/v1/ui/floorplans/' + encodeURIComponent(fl) + '/calibrate', {method:'POST', body:'{}'})
        .then(r => {
          fpCalOutcome = Object.assign({ floor: fl }, r);
          renderCalibrationOutcome(r, 'entire floor');
          const conflicts = (r.conflicts || []).length;
          const msg = r.solved
            ? 'calibrated ' + ((r.updated || []).length) + ' AP/band(s)'
            : (conflicts ? 'calibration NOT solved: ' + conflicts + ' conflict(s) block all updates' : 'calibration not solved: insufficient observations');
          status(msg, r.solved ? '' : 'bad');
          const el = $('fp-verify-status');
          if (el) { el.textContent = msg; el.className = r.solved ? 'ok' : 'bad'; }
          if (r.solved) refreshPendingBadge();
          const fp = floors.find(f => f.floor === currentFloor);
          if (fp) drawFloor(fp);
        })
        .catch(e => { status(e.message, 'bad'); const el = $('fp-verify-status'); if (el) { el.textContent = 'calibration failed: ' + e.message; el.className = 'bad'; } });
      break;
    }
    case 'calibrate-selected-ap': {
      const fl = currentFloor || (floors[0] && floors[0].floor);
      if (!fl) { status('no floorplan selected', 'bad'); break; }
      if (!selectedAp) { status('select an AP on the plan to calibrate', 'bad'); break; }
      stopFpVerifyPoll();
      api('/v1/ui/floorplans/' + encodeURIComponent(fl) + '/calibrate', {method:'POST', body:JSON.stringify({ap:selectedAp})})
        .then(r => {
          fpCalOutcome = Object.assign({ floor: fl }, r);
          renderCalibrationOutcome(r, selectedAp);
          const conflicts = (r.conflicts || []).length;
          const msg = r.solved
            ? 'calibrated ' + selectedAp + ': ' + ((r.updated || []).length) + ' AP/band(s)'
            : (conflicts ? 'calibration NOT solved for ' + selectedAp + ': ' + conflicts + ' conflict(s) block all updates' : 'calibration not solved for ' + selectedAp + ': insufficient observations');
          status(msg, r.solved ? '' : 'bad');
          const el = $('fp-verify-status');
          if (el) { el.textContent = msg; el.className = r.solved ? 'ok' : 'bad'; }
          if (r.solved) refreshPendingBadge();
          const fp = floors.find(f => f.floor === currentFloor);
          if (fp) drawFloor(fp);
        })
        .catch(e => { status(e.message, 'bad'); const el = $('fp-verify-status'); if (el) { el.textContent = 'calibration failed: ' + e.message; el.className = 'bad'; } });
      break;
    }
    case 'kick-sta': kickSta(); break;
    case 'reauth-sta': reauthSta(); break;
    case 'toggle-blacklist-sta': toggleBlacklistSta(); break;
    case 'add-blacklist': addBlacklist(); break;
    case 'refresh-blacklist': loadBlacklist(); break;
    case 'mdns-refresh': loadMdnsInventory(); break;
    case 'mdns-toggle-approve': mdnsToggleApprove(el); break;
    case 'mdns-area-toggle': mdnsAreaToggle(el); break;
    case 'mdns-whitelist-confirm': mdnsWhitelistConfirm(el); break;
    case 'mdns-dialog-cancel': document.getElementById('mdns-dialog-backdrop')?.remove(); break;
    case 'unblacklist-mac': unblacklistMac(el.dataset.mac); break;
    case 'clients-mode': setClientsMode(el.dataset.mode, {fresh:true}); break;
    case 'clients-refresh': loadClientsView(); break;
    case 'open-sta': renderSta(activeSta); break;
    case 'toggle-floor-edit': toggleFloorEdit(); break;
    case 'fp-step': setFpStep(el.dataset.fpStep); break;
    case 'save-floor': saveFloor(); break;
    case 'import-floor': importFloor(); break;
    case 'apply-import': applyImport(); break;
    case 'save-floor-settings': saveFloorSettings(); break;
    case 'toggle-measure': toggleMeasure(); break;
    case 'toggle-draw-wall': toggleDrawWall(); break;
    case 'draw-area-polygon': toggleAreaDraw(); break;
    case 'save-area-polygon': saveAreaPolygon(); break;
    case 'clear-area-polygon': areaDraft = []; areaDrawMode = false; updateModeButtons(); updateFpHint(); { const fpX = floors.find(f=>f.floor===currentFloor); if (fpX) { drawFloor(fpX); renderAreaInspector(fpX); } } break;
    case 'assign-area-polygon': assignAreaPolygon(); break;
    case 'delete-area-polygon': deleteAreaPolygon(); break;
    case 'place-ap': togglePlaceAp(); break;
    case 'move-ap-on-plan': if (selectedAp) { moveApMode = !moveApMode; placeApMode = false; probeMode = false; dragTarget = null; updateModeButtons(); updateFpHint(); const fp = floors.find(f=>f.floor===currentFloor); if (fp) drawFloor(fp); } break;
    case 'move-ap-floor': moveApToFloor(); break;
    case 'return-ap': returnApToInventory(); break;
    case 'create-planned-ap': createPlannedAp(); break;
    case 'delete-planned-ap': deletePlannedAp(); break;
    case 'assign-planned-ap': assignPlannedAp(); break;
    case 'new-area': newAreaEditor(); break;
    case 'save-area': saveArea(); break;
    case 'delete-area': deleteArea(); break;
    case 'assign-area': assignArea(); break;
    case 'save-planned-group': savePlannedGroup(); break;
    case 'toggle-probe': toggleProbe(); break;
    case 'simulate-floor': simulateFloor(); break;
    case 'clear-simulation': clearSimulation(); break;
    case 'plan-rf': planRf(); break;
    case 'load-channel-history': loadChannelHistory(); break;
    case 'new-profile': newProfile(); break;
    case 'save-profile': saveProfile(); break;
    case 'reset-profile': resetProfile(); break;
    case 'select-floor': gotoFloor(el.dataset.floor); break;
    case 'open-ap': ev.stopPropagation(); gotoAp(el.dataset.ap || el.textContent); break;
    case 'delete-wall': deleteWall(el.dataset.wallId); break;
    case 'apply-plan': applyPlan(); break;
    case 'review-commit': reviewCommit(); break;
    case 'open-pending-panel': openPendingPanel(); break;
    case 'close-pending-panel': closePendingPanel(); break;
    case 'discard-candidate': discardCandidate(); break;
    case 'commit-candidate': commitCandidate(); break;
  }
});
document.addEventListener('input', ev => {
  // Area search inside a lookup-areas picker: filter rows by substring.
  const search = ev.target.closest('.mdns-area-search');
  if (search) {
    const needle = search.value.trim().toLowerCase();
    const picker = search.parentElement.querySelector('.mdns-area-picker');
    if (picker) {
      picker.querySelectorAll('.mdns-area-row').forEach(l => {
        l.style.display = !needle || l.textContent.toLowerCase().includes(needle) ? '' : 'none';
      });
    }
    return;
  }
  const el = ev.target.closest('[data-plan-field]');
  if (el && lastPlan) {
    const ap = el.dataset.ap, band = el.dataset.band, field = el.dataset.planField;
    const c = (lastPlan.changes || []).find(x => x.ap === ap && x.band === band);
    if (c) {
      const val = Number(el.value);
      if (field === 'channel' && Number.isInteger(val) && val > 0) c.recommended_channel = val;
      if (field === 'txpower' && Number.isFinite(val)) c.recommended_txpower_dbm = Math.max(0, Math.min(33, Math.round(val)));
    }
    document.querySelectorAll('[data-plan-field]').forEach(o => {
      if (o !== el && o.dataset.planField === field && o.dataset.ap === ap && o.dataset.band === band) o.value = el.value;
    });
  }
  const cm = ev.target.closest('[data-commit-comment]');
  if (cm) document.querySelectorAll('[data-commit-comment]').forEach(o => { if (o !== cm) o.value = cm.value; });
});
document.addEventListener('change', ev => {
  const el = ev.target.closest('[data-change]');
  if (!el) return;
  switch (el.dataset.change) {
    case 'load-overview': loadOverview(); break;
    case 'open-sta': renderSta(activeSta); break;
    case 'load-profile-editor': loadProfileEditor(); break;
    case 'rf-band': refreshRfApOptions(); { const fp = floors.find(f => f.floor === currentFloor); if (fp) drawFloor(fp); } break;
    case 'mdns-filter': loadMdnsInventory(); break;
    case 'wall-profile': overrideWall(el.dataset.wallId, el.value); break;
    case 'wall-atten': overrideWallAtt(el.dataset.wallId, el.value); break;
    case 'ap-profile': {
      const prof = ANTENNA_PROFILES[el.value];
      if (prof) {
        if ($('fp-ap-elevation')) $('fp-ap-elevation').value = prof.elevation;
        if ($('fp-ap-gain')) $('fp-ap-gain').value = prof.gain;
      }
      break;
    }
    case 'ap-insp-profile': updateApAntennaProfile(el.dataset.ap, el.value); break;
    case 'fp-area-select': loadAreaEditor(el.value); break;
  }
});
const lp = $('login-pass');
if (lp) lp.addEventListener('keydown', ev => { if (ev.key === 'Enter') login(); });
const cf = $('clients-filter');
if (cf) cf.addEventListener('input', () => {
  clientsFilter = cf.value;
  clearTimeout(clientsFilterTimer);
  clientsFilterTimer = setTimeout(loadClientsView, 300);
});
['ov-range','sta-range'].forEach(id => { const el = $(id); if (el) el.addEventListener('change', persistUiState); });
// Re-render charts whenever their container actually changes size: window
// resizes, a tab becoming visible (0 → real width), font reflow. Draw is
// cheap (cached dataset) and only fires for real width changes.
const chartRO = (typeof ResizeObserver !== 'undefined') ? new ResizeObserver(entries => {
  for (const e of entries) {
    const c = lastCharts.find(c => c.el === e.target);
    if (c && e.contentRect.width > CHART_MIN_W) c.draw();
  }
}) : null;
function observeChart(el) { if (chartRO) chartRO.observe(el); }
boot();
