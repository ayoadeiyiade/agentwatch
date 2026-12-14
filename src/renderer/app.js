// AgentWatch dashboard client. Talks to the backend over REST + WebSocket.
// Works identically whether loaded in the Electron window or a plain browser,
// because it uses the page's own origin.
(function () {
  const API = location.origin;
  const WS = (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host + '/ws';

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const time = (ms) => (ms ? new Date(ms).toLocaleTimeString() : '-');

  const sessions = new Map();
  let selected = null;
  let running = true;
  let dirty = false;
  let caseCount = 0;
  let sensor = null;
  let web = false;
  let trust = { key: null, trusted: false };
  let ingestSt = null;
  let devs = null;
  let settings = null;

  // ---- WebSocket ----
  let ws;
  function connect() {
    ws = new WebSocket(WS);
    ws.onopen = () => setLink(true);
    ws.onclose = () => { setLink(false); setTimeout(connect, 1500); };
    ws.onerror = () => ws.close();
    ws.onmessage = (e) => handle(JSON.parse(e.data));
  }
  function setLink(ok) {
    $('link-dot').className = 'dot ' + (ok ? 'ok' : 'off');
    $('link-text').textContent = ok ? 'live' : 'reconnecting…';
  }

  function handle(msg) {
    switch (msg.type) {
      case 'snapshot':
        sessions.clear();
        (msg.sessions || []).forEach((s) => sessions.set(s.id, s));
        caseCount = (msg.cases || []).length;
        running = msg.running;
        buildAgentButtons(msg.agents || []);
        updateToggle();
        if (msg.sensor) { sensor = msg.sensor; settings = msg.settings; web = !!msg.web; trust = msg.trust || trust; ingestSt = msg.ingest || null; renderNet(); }
        mark();
        break;
      case 'network':
        sensor = msg.sensor; settings = msg.settings; trust = msg.trust || trust; ingestSt = msg.ingest || ingestSt; renderNet();
        break;
      case 'devices':
        devs = msg; if (!$('devices-modal').hidden) renderDevices();
        break;
      case 'update':
      case 'watchlist':
        sessions.set(msg.session.id, msg.session);
        mark();
        if (selected === msg.session.id) refreshDetail();
        break;
      case 'redirect':
        sessions.set(msg.session.id, msg.session);
        caseCount++;
        toast(msg.session.id, msg.caseFile);
        mark();
        if (selected === msg.session.id) refreshDetail();
        break;
      case 'decoy':
        sessions.set(msg.session.id, msg.session);
        mark();
        if (selected === msg.session.id) refreshDetail();
        break;
      case 'forget':
        sessions.delete(msg.id);
        if (selected === msg.id) { selected = null; showEmpty(); }
        mark();
        break;
    }
  }

  // ---- board ----
  function mark() { dirty = true; }
  function loop() {
    if (dirty) { dirty = false; render(); }
    requestAnimationFrame(loop);
  }

  function render() {
    const list = [...sessions.values()].sort((a, b) => rank(b) - rank(a) || b.score - a.score);
    let active = 0, watch = 0, redir = 0;
    for (const s of sessions.values()) {
      active++;
      if (s.status === 'watchlist') watch++;
      if (s.status === 'redirected') redir++;
    }
    $('c-active').textContent = active;
    $('c-watch').textContent = watch;
    $('c-redir').textContent = redir;
    $('c-cases').textContent = caseCount;

    const board = $('board');
    board.innerHTML = list.map(rowHtml).join('') || '<div class="empty muted" style="padding:20px">Listening. No host has touched the bait services yet. That is the normal quiet state.</div>';
    for (const el of board.querySelectorAll('.row')) {
      el.addEventListener('click', () => select(el.dataset.id));
    }
  }
  function rank(s) { return s.status === 'redirected' ? 3 : s.status === 'watchlist' ? 2 : 1; }

  function rowHtml(s) {
    const pct = Math.min(100, (s.score / 100) * 100);
    const cls = s.score >= 70 ? 'redir' : s.score >= 35 ? 'watch' : '';
    const typeBadge = s.status === 'redirected'
      ? '<span class="badge redirected">in decoy</span>'
      : s.status === 'watchlist'
        ? '<span class="badge agent">watchlist</span>'
        : '<span class="badge human">normal</span>';
    const chips = s.firedTypes.slice(0, 4).map((t) => `<span class="chip">${esc(t)}</span>`).join('');
    return `<div class="row ${s.status} ${selected === s.id ? 'sel' : ''}" data-id="${esc(s.id)}">
      <div>
        <div class="idline"><span class="sid">${esc(s.id)}</span><span class="src">${esc(s.srcIp)}</span>${typeBadge}</div>
        <div class="sigrow">${chips || '<span class="chip" style="opacity:.4">no signals</span>'}${s.decoyTouches ? `<span class="chip" style="color:var(--red)">decoy &times;${s.decoyTouches}</span>` : ''}</div>
      </div>
      <div class="meter">
        <div class="track"><div class="fill ${cls}" style="width:${pct}%"></div></div>
        <div class="mark m35" style="left:35%"></div>
        <div class="mark m70" style="left:70%"></div>
        <div class="val">${s.score.toFixed(0)}</div>
      </div>
    </div>`;
  }

  // ---- detail ----
  function showEmpty() { $('detail-empty').hidden = false; $('detail-body').hidden = true; }
  function select(id) { selected = id; render(); refreshDetail(); }

  async function refreshDetail() {
    if (!selected) return;
    let d;
    try { d = await (await fetch(API + '/api/session/' + encodeURIComponent(selected))).json(); }
    catch { return; }
    if (d.error) return;
    $('detail-empty').hidden = true;
    $('detail-body').hidden = false;
    $('detail-body').innerHTML = detailHtml(d);
    wireExports(d);
  }

  function detailHtml(d) {
    const statusColor = d.status === 'redirected' ? 'var(--red)' : d.status === 'watchlist' ? 'var(--amber)' : 'var(--green)';
    const sig = (d.signals || []).slice().reverse().map((s) => `
      <div class="tl-item">
        <div><span class="tl-type">${esc(s.type)}</span> <span class="tl-add">+${s.added} &rarr; ${s.scoreAfter}</span></div>
        <div class="tl-detail">${esc(s.detail)}</div>
        <div class="tl-ts">${time(s.ts)}</div>
      </div>`).join('') || '<p class="muted">No behavioral signals yet.</p>';

    const decoy = (d.decoyLog || []).slice().reverse().map((t) => `
      <div class="dl"><span>${time(t.ts)}</span><span>${esc(t.method)} ${esc(t.path)} <span class="sens ${esc(t.sensitivity)}">${esc(t.sensitivity)}</span></span><span style="color:var(--muted)">${esc(t.resource)}</span></div>`).join('');

    const caseHtml = d.caseFile ? caseBox(d.caseFile) : '';

    return `
      <div class="d-head">
        <div>
          <h2>${esc(d.id)}</h2>
          <div class="d-sub">${esc(d.srcIp)} · ${d.events} events · first seen ${time(d.firstTs)} · human baseline ~${d.baselineHumanIntervalMs}ms</div>
        </div>
        <div style="text-align:right">
          <div class="d-score" style="color:${statusColor}">${d.score.toFixed(1)}</div>
          <div class="d-sub" style="color:${statusColor}">${d.status}</div>
        </div>
      </div>
      ${spark(d.scoreHistory)}
      <div class="section-t">Behavior timeline</div>
      <div class="timeline">${sig}</div>
      ${d.decoyLog && d.decoyLog.length ? `<div class="section-t">Decoy activity — ${d.decoyLog.length} resources touched</div><div class="decoy-log">${decoy}</div>` : ''}
      ${caseHtml}`;
  }

  function spark(hist) {
    if (!hist || hist.length < 2) return '';
    const w = 100, h = 46, max = 100;
    const pts = hist.map((p, i) => {
      const x = (i / (hist.length - 1)) * w;
      const y = h - (Math.min(p.score, max) / max) * h;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    }).join(' ');
    const y35 = h - (35 / max) * h, y70 = h - (70 / max) * h;
    return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      <line x1="0" y1="${y35}" x2="${w}" y2="${y35}" stroke="#ffb224" stroke-opacity=".3" stroke-width=".5"/>
      <line x1="0" y1="${y70}" x2="${w}" y2="${y70}" stroke="#ff4d58" stroke-opacity=".4" stroke-width=".5"/>
      <polyline points="${pts}" fill="none" stroke="#35e0d4" stroke-width="1.2" vector-effect="non-scaling-stroke"/>
    </svg>`;
  }

  function caseBox(cf) {
    const acts = (cf.recommendedActions || []).map((a) => `<li>${esc(a)}</li>`).join('');
    return `<div class="section-t">Case file ${esc(cf.caseId)}</div>
      <div class="casebox">
        <div><span class="case-profile">${esc(cf.matchedProfile.name)}</span> <span class="case-conf">confidence ${cf.confidence}%</span></div>
        <div class="case-blurb">${esc(cf.matchedProfile.blurb)}</div>
        <ul class="case-actions">${acts}</ul>
        <div class="scope">${esc(cf.scopeNote)}</div>
        <div class="exports">
          <button class="btn small" id="exp-json">Export JSON</button>
          <button class="btn small" id="exp-md">Export Markdown</button>
          <button class="btn small" id="exp-copy">Copy Markdown</button>
        </div>
      </div>`;
  }

  function wireExports(d) {
    const cf = d.caseFile; if (!cf) return;
    const dl = (name, text, mime) => {
      const blob = new Blob([text], { type: mime });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = name; a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    };
    const j = $('exp-json'); if (j) j.onclick = () => dl(cf.caseId + '.json', JSON.stringify(cf, null, 2), 'application/json');
    const m = $('exp-md'); if (m) m.onclick = async () => dl(cf.caseId + '.md', await (await fetch(API + '/api/case/' + encodeURIComponent(cf.caseId) + '/markdown')).text(), 'text/markdown');
    const c = $('exp-copy'); if (c) c.onclick = async () => {
      const t = await (await fetch(API + '/api/case/' + encodeURIComponent(cf.caseId) + '/markdown')).text();
      navigator.clipboard?.writeText(t); c.textContent = 'Copied'; setTimeout(() => (c.textContent = 'Copy Markdown'), 1200);
    };
  }

  // ---- controls ----
  function updateToggle() { $('toggle').textContent = running ? 'Pause demo' : 'Resume demo'; }
  $('toggle').addEventListener('click', async () => {
    running = !running; updateToggle();
    await post({ running });
  });
  function buildAgentButtons(agents) {
    const names = { data_scraper: 'Scraper', credential_harvester: 'Cred harvester', adaptive_intruder: 'Adaptive', recon_probe: 'Recon' };
    $('agent-buttons').innerHTML = agents.map((a) => `<button class="btn small" data-agent="${esc(a)}">${esc(names[a] || a)}</button>`).join(' ');
    for (const b of $('agent-buttons').querySelectorAll('[data-agent]')) {
      b.addEventListener('click', () => post({ spawnAgent: b.dataset.agent }));
    }
  }
  async function post(body) {
    try { await fetch(API + '/api/control', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }); } catch {}
  }

  function toast(id, cf) {
    const el = document.createElement('div');
    el.className = 'toast';
    el.innerHTML = `Redirected <span class="t-id">${esc(id)}</span> into decoy<br><span style="color:var(--muted);font-size:12px">${esc(cf ? cf.matchedProfile.name : '')}</span>`;
    el.addEventListener('click', () => select(id));
    $('toasts').appendChild(el);
    setTimeout(() => el.remove(), 7000);
  }

  // ---- network bar + settings ----
  function renderNet() {
    if (!sensor) return;
    if (web) {
      $('trybar').hidden = false;
      $('open-settings').hidden = true;
      $('open-devices').hidden = true;
      $('demo-controls').hidden = false;
      $('net-dot').className = 'dot ok';
      $('net-text').innerHTML = 'Public demo of AgentWatch. The desktop app watches your own network; this page runs the same engine on a decoy API anyone can try.';
      return;
    }
    const ifs = sensor.interfaces || [];
    const ok = (sensor.listeners || []).filter((l) => l.ok);
    const bad = (sensor.listeners || []).filter((l) => !l.ok);
    $('net-dot').className = 'dot ' + (ifs.length && ok.length ? 'ok' : 'off');
    if (!ifs.length) {
      $('net-text').innerHTML = 'No network connection. AgentWatch will start watching as soon as you connect.';
    } else {
      const name = sensor.ssid ? `Wi-Fi <b>${esc(sensor.ssid)}</b>` : `<b>${esc(ifs[0].name)}</b>`;
      $('net-text').innerHTML = `Watching ${name} as <b>${esc(ifs[0].address)}</b> · ${ok.length} bait services up${bad.length ? ', ' + bad.length + ' port(s) busy' : ''} · ${sensor.events} events seen`;
    }
    const demo = !!(settings && settings.demoTraffic);
    $('demo-controls').hidden = !demo;
    if (!$('settings-modal').hidden) renderSettingsDetail();
  }
  function renderSettingsDetail() {
    const ifs = sensor.interfaces || [];
    const lines = ifs.length
      ? ifs.map((i) => `<div>${esc(i.name)} <span class="mono">${esc(i.cidr || i.address)}</span></div>`).join('')
      : '<div class="bad">Not connected to a network.</div>';
    const ls = (sensor.listeners || []).map((l) => `<span class="mono ${l.ok ? 'good' : 'bad'}">${l.kind}:${l.port}${l.ok ? '' : ' (busy)'}</span>`).join(' &nbsp; ');
    const ex = ifs.length ? `http://${ifs[0].address}:8080/` : "http://&lt;this PC address&gt;:8080/";
    $('net-detail').innerHTML = `${sensor.ssid ? '<div>Wi-Fi: <b>' + esc(sensor.ssid) + '</b></div>' : ''}${lines}<div style="margin-top:6px">${ls}</div><div class="muted" style="margin-top:8px">To test: from a phone on this Wi-Fi, open <span class="mono">${ex}</span> and click around. It will show up here as a new host.</div>`;
  }
  function openSettings() {
    if (!settings) return;
    for (const k of ['startAtLogin', 'notify', 'watchConnections', 'monitorSelf', 'demoTraffic', 'ingestEnabled']) $('s-' + k).checked = !!settings[k];
    $('s-trust').checked = !!trust.trusted;
    $('s-trust').disabled = !trust.key;
    renderIngest();
    $('s-allowlist').value = (settings.allowlist || []).join('\n');
    $('s-saved').textContent = '';
    renderSettingsDetail();
    $('settings-modal').hidden = false;
  }
  $('open-settings').addEventListener('click', openSettings);
  $('close-settings').addEventListener('click', () => { $('settings-modal').hidden = true; });
  $('save-settings').addEventListener('click', async () => {
    const body = { allowlist: $('s-allowlist').value.split(/\s+/).filter(Boolean) };
    for (const k of ['startAtLogin', 'notify', 'watchConnections', 'monitorSelf', 'demoTraffic', 'ingestEnabled']) body[k] = $('s-' + k).checked;
    try {
      const r = await (await fetch(API + '/api/settings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })).json();
      settings = r.settings; sensor = r.sensor; ingestSt = r.ingest || ingestSt; renderNet();
      if (!!$('s-trust').checked !== !!trust.trusted && trust.key) {
        const t = await (await fetch(API + '/api/network/trust', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ trusted: $('s-trust').checked }) })).json();
        trust = t.trust; ingestSt = t.ingest || ingestSt; renderNet();
      }
      renderIngest();
      $('s-saved').textContent = 'Saved';
    } catch { $('s-saved').textContent = 'Could not save'; }
  });
  fetch(API + '/api/network').then((r) => r.json()).then((m) => { sensor = m.sensor; settings = m.settings; web = !!m.web; trust = m.trust || trust; ingestSt = m.ingest || null; renderNet(); }).catch(() => {});
  if (!web) fetch(API + '/api/devices').then((r) => r.json()).then((d) => { devs = d; }).catch(() => {});

  // ---- gateway ingest box ----
  function renderIngest() {
    const box = $('ingest-box');
    const on = settings && settings.ingestEnabled;
    box.hidden = !on;
    if (!on) return;
    const ip = sensor && sensor.interfaces && sensor.interfaces[0] ? sensor.interfaces[0].address : '<this PC address>';
    const cmd = `sudo node gateway.js --url http://${ip}:7414/ingest --token ${settings.ingestToken} --iface eth0 --lan 192.168.1.0/24`;
    box.innerHTML = `<div>Status: <b>${ingestSt && ingestSt.listening ? 'listening on port ' + ingestSt.port : 'save to start'}</b>${ingestSt ? ' · ' + ingestSt.accepted + ' events received' : ''}</div><div class="mono" style="word-break:break-all;margin-top:6px">${esc(cmd)}</div><div style="margin-top:6px"><button class="btn small" id="new-token">New token</button></div>`;
    $('new-token').addEventListener('click', async () => {
      const r = await (await fetch(API + '/api/ingest/token', { method: 'POST' })).json();
      settings = r.settings; renderIngest();
    });
  }

  // ---- devices ----
  const PORT_NAMES = { 22: 'ssh', 23: 'telnet', 53: 'dns', 80: 'http', 135: 'rpc', 139: 'netbios', 443: 'https', 445: 'smb', 3389: 'rdp', 8080: 'http-alt' };
  async function post(path, body) {
    devs = await (await fetch(API + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) })).json();
    renderDevices();
  }
  function renderDevices() {
    if (!devs) return;
    const st = $('dev-status'); const ac = $('dev-actions'); const tb = $('dev-table');
    if (!devs.network) { st.innerHTML = 'Not connected to a network.'; ac.innerHTML = ''; tb.innerHTML = ''; return; }
    if (!devs.trusted) {
      st.innerHTML = `<b>${esc(devs.network)}</b><br>This network is not marked as yours, so AgentWatch is not scanning it. On a cafe, hotel or other network you do not run, leave it that way. AgentWatch still protects this PC there.`;
      ac.innerHTML = '<button class="btn primary" id="dev-trust">This network is mine, list its devices</button>';
      tb.innerHTML = '';
      $('dev-trust').addEventListener('click', async () => {
        const t = await (await fetch(API + '/api/network/trust', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ trusted: true }) })).json();
        trust = t.trust; renderNet();
        devs = await (await fetch(API + '/api/devices')).json(); renderDevices();
      });
      return;
    }
    const unknown = devs.devices.filter((d) => !d.known).length;
    st.innerHTML = `<b>${esc(devs.network)}</b> · ${devs.devices.length} devices · ${unknown} not yet marked known${devs.scanning ? ' · scanning…' : ''}${devs.baselined ? '' : '<div class="muted">First, look the list over. When you recognize everything, press "I recognize all of these". After that, any new device that joins raises an alert.</div>'}`;
    ac.innerHTML = '<button class="btn small" id="dev-scan">Scan now</button><button class="btn small" id="dev-all">I recognize all of these</button>';
    $('dev-scan').addEventListener('click', () => post('/api/devices/scan'));
    $('dev-all').addEventListener('click', () => post('/api/devices/known', { all: true }));
    const rows = devs.devices.map((d) => {
      const ports = (d.ports || []).map((p) => `${p}${PORT_NAMES[p] ? '/' + PORT_NAMES[p] : ''}`).join(', ') || 'none seen';
      return `<tr><td class="mono">${esc(d.ip)}</td><td>${esc(d.name || '')}<div class="muted mono">${esc(d.mac)}</div></td><td>${esc(d.vendor)}</td><td>${esc(ports)}</td><td><span class="tag ${d.known ? 'known' : 'new'}">${d.known ? 'known' : 'new'}</span>${d.known ? '' : `<div><button class="btn small" data-mac="${esc(d.mac)}">Mark known</button></div>`}</td></tr>`;
    }).join('');
    tb.innerHTML = `<table><thead><tr><th>Address</th><th>Name</th><th>Maker</th><th>Open ports</th><th>Status</th></tr></thead><tbody>${rows || '<tr><td colspan="5" class="muted">No devices found yet. The first scan takes a few seconds.</td></tr>'}</tbody></table>`;
    tb.querySelectorAll('button[data-mac]').forEach((b) => b.addEventListener('click', () => post('/api/devices/known', { mac: b.dataset.mac })));
  }
  $('open-devices').addEventListener('click', async () => {
    devs = await (await fetch(API + '/api/devices')).json();
    $('devices-modal').hidden = false; renderDevices();
  });
  $('close-devices').addEventListener('click', () => { $('devices-modal').hidden = true; });

  // ---- try-it (public demo) ----
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const out = (t) => { const o = $('try-out'); o.hidden = false; o.textContent = t; };
  async function hit(path, opts) {
    try { return await fetch('/bait' + path, opts); } catch { return { status: 0, text: async () => '' }; }
  }
  async function runHuman() {
    $('try-human').disabled = true;
    out('Browsing at a human pace (about 3 seconds between clicks)...');
    for (const p of ['/', '/login', '/api/status']) { const r = await hit(p); out(out.last = (out.last || '') + `\nGET ${p} -> ${r.status}`); await sleep(3000); }
    out.last = '';
    out('Done. A person-like session stays "normal": nothing fires, nothing is redirected.');
    await focusMe(); $('try-human').disabled = false;
  }
  async function runAgent() {
    $('try-agent').disabled = true;
    out('Acting like an automated agent: fast sweep, wrong passwords, then reacting to errors...');
    const paths = ['users', 'orders', 'keys', 'admin', 'v1/users', 'v2/users', 'backup', 'config', '.env', 'customers', 'secrets', 'tokens', 'export', 'dump'];
    for (const p of paths) await hit('/api/' + p);
    for (let i = 1; i <= 5; i++) {
      await hit('/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ user: 'admin', password: 'guess' + i }) });
    }
    await sleep(400);
    const r = await hit('/api/keys');
    const txt = await r.text();
    out(`After the burst, GET /api/keys -> ${r.status}\n${txt.slice(0, 400)}\n\nIf those keys say FAKE, you were moved into the decoy. Open your session on the left to see why.`);
    await focusMe(); $('try-agent').disabled = false;
  }
  async function focusMe() {
    try { const m = await (await fetch(API + '/api/me')).json(); setTimeout(() => select(m.id), 600); } catch {}
  }
  $('try-human').addEventListener('click', runHuman);
  $('try-agent').addEventListener('click', runAgent);

  // ---- boot ----
  // load meta for initial toggle/agents in case the WS snapshot is slow
  fetch(API + '/api/meta').then((r) => r.json()).then((m) => { running = m.running; updateToggle(); buildAgentButtons(m.agents || []); }).catch(() => {});
  connect();
  requestAnimationFrame(loop);
})();
