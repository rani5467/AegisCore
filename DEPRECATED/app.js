// ════════════════════════════════════════════════
// HEXSTRIKE ENTERPRISE — SOC DASHBOARD JS
// ════════════════════════════════════════════════

let cfg = {
  apiUrl: 'http://localhost:8005',
  model: 'universal',
  team: 'red',
  claudeKey: '', nvidiaKey: '', geminiKey: '', ollamaUrl: 'http://localhost:11434',
  token: '', backendOnline: false
};

let busy = false;
let chatHist = [];
let activeTasks = {};
let currentApprovalRequestId = null;

// ════════════════════════════════════════════════
// CORE INIT
// ════════════════════════════════════════════════
window.onload = () => {
  loadConfig();
  // Clock
  setInterval(() => {
    const clock = document.getElementById('clock');
    if(clock) clock.textContent = new Date().toLocaleTimeString('fr-FR', {hour12:false});
  }, 1000);

  buildExploits();
  initRealTimeData();
  tryConnectBackend();
  setTimeout(() => showTab('dashboard'), 100);

  // Setup Approval Handlers
  const approveBtn = document.getElementById('approveBtn');
  const rejectBtn = document.getElementById('rejectBtn');
  if(approveBtn) approveBtn.onclick = () => sendApproval(true);
  if(rejectBtn) rejectBtn.onclick = () => sendApproval(false);
};

// ════════════════════════════════════════════════
// CONFIG & LOCAL STORAGE
// ════════════════════════════════════════════════
function loadConfig() {
  try {
    const s = localStorage.getItem('hexstrike_cfg');
    if(s) {
      const saved = JSON.parse(s);
      Object.assign(cfg, saved);
    }
    updateUI();
  } catch(e) { console.error("Config load error", e); }
}

function saveConfig() {
  cfg.apiUrl = document.getElementById('apiUrl').value.trim();
  cfg.claudeKey = document.getElementById('claudeKey').value.trim();
  cfg.nvidiaKey = document.getElementById('nvidiaKey').value.trim();
  cfg.geminiKey = document.getElementById('geminiKey').value.trim();
  cfg.ollamaUrl = document.getElementById('ollamaUrl').value.trim();
  cfg.model = document.getElementById('modelSel').value;
  
  localStorage.setItem('hexstrike_cfg', JSON.stringify(cfg));
  setModel(cfg.model);
  closeModal();
  tryConnectBackend();
}

function updateUI() {
  if(document.getElementById('apiUrl')) document.getElementById('apiUrl').value = cfg.apiUrl || 'http://localhost:8005';
  if(document.getElementById('claudeKey')) document.getElementById('claudeKey').value = cfg.claudeKey || '';
  if(document.getElementById('nvidiaKey')) document.getElementById('nvidiaKey').value = cfg.nvidiaKey || '';
  if(document.getElementById('geminiKey')) document.getElementById('geminiKey').value = cfg.geminiKey || '';
  if(document.getElementById('ollamaUrl')) document.getElementById('ollamaUrl').value = cfg.ollamaUrl || 'http://localhost:11434';
  if(document.getElementById('modelSel')) document.getElementById('modelSel').value = cfg.model || 'universal';
  setModel(cfg.model);
}

// ════════════════════════════════════════════════
// BACKEND COMM & WEBSOCKET
// ════════════════════════════════════════════════
async function tryConnectBackend() {
  const statusEl = document.getElementById('connStatus');
  const barEl = document.getElementById('apiBar');
  
  try {
    const resp = await fetch(`${cfg.apiUrl}/api/health`, { signal: AbortSignal.timeout(3000) });
    if(resp.ok) {
      cfg.backendOnline = true;
      if(statusEl) statusEl.textContent = "✅ HexStrike Core Connecté — " + cfg.apiUrl;
      if(barEl) {
        barEl.className = "api-bar connected";
        barEl.textContent = `✅ HexStrike Enterprise Core Connecté — ${cfg.apiUrl} — Intelligence Ready`;
      }
      
      const bst = document.getElementById('backend-status-term');
      if(bst) { bst.style.color = "var(--green)"; bst.textContent = "Connecté — " + cfg.apiUrl; }
      
      const bml = document.getElementById('backend-ml');
      if(bml) { bml.style.color = "var(--green)"; bml.textContent = "Connecté"; }

      await loginBackend();
      checkKaliTools();
      initWebSocket();
    } else {
        throw new Error("Offline");
    }
  } catch(e) {
    cfg.backendOnline = false;
    if(statusEl) statusEl.textContent = "❌ Core déconnecté. Lancez: python3 backend/run.py";
    if(barEl) {
      barEl.className = "api-bar";
      barEl.textContent = "⚠️ Backend non connecté. Cliquez pour configurer.";
    }
  }
}

async function loginBackend() {
  try {
    const fd = new FormData();
    fd.append('username', 'admin');
    fd.append('password', 'admin123');
    const r = await fetch(`${cfg.apiUrl}/api/auth/login`, { method: 'POST', body: fd });
    if(r.ok) {
      const data = await r.json();
      cfg.token = data.access_token;
    }
  } catch(e) {}
}

function initWebSocket() {
  if(!cfg.backendOnline) return;
  const wsUrl = cfg.apiUrl.replace('http', 'ws') + '/ws/hexstrike_ui_' + Math.floor(Math.random()*1000);
  const ws = new WebSocket(wsUrl);
  
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if(msg.type === 'approval_required') {
        handleApprovalRequest(msg.data);
      } else if(msg.type === 'terminal') {
        handleTerminalUpdate(msg.data);
      } else if(msg.type === 'nexus_update') {
        handleNexusUpdate(msg.data);
      } else if(msg.type === 'alert') {
        loadAlerts();
        addSiemLog(`[ALERT] ${msg.data.description}`, true);
      }
    } catch(e){ console.error("WS Parse Error", e); }
  };

  ws.onclose = () => {
    setTimeout(() => { if(cfg.backendOnline) initWebSocket(); }, 5000);
  };
}

// ════════════════════════════════════════════════
// ENTERPRISE HANDLERS (HITL & TASKS)
// ════════════════════════════════════════════════

function handleApprovalRequest(data) {
  currentApprovalRequestId = data.id;
  const content = document.getElementById('approvalContent');
  if(content) {
    content.innerHTML = `
      <div style="margin-bottom:10px"><strong>COMMAND / PLAN:</strong></div>
      <div style="color:var(--cyan);font-weight:bold;white-space:pre-wrap">${data.command}</div>
      <div style="margin-top:10px;font-size:10px;color:var(--dim)">Request ID: ${data.id}</div>
    `;
  }
  document.getElementById('approvalModal').classList.add('on');
}

async function sendApproval(granted) {
  if(!currentApprovalRequestId) return;
  const endpoint = granted ? '/api/enterprise/approve' : '/api/enterprise/reject';
  await apiCall(endpoint, 'POST', { request_id: currentApprovalRequestId });
  document.getElementById('approvalModal').classList.remove('on');
  currentApprovalRequestId = null;
  addSiemLog(`[SOVEREIGNTY] Command ${granted ? 'APPROVED' : 'REJECTED'}`);
}

function handleTerminalUpdate(data) {
  if(data.task_id) {
    activeTasks[data.task_id] = data;
    updateTaskList();
  }
  const statusTag = data.status ? `[${data.status.toUpperCase()}]` : "";
  addSiemLog(`${statusTag} ${data.tool || 'SHELL'}: ${data.output.substring(0, 100)}...`, data.status === 'failed');
}

function updateTaskList() {
  const list = document.getElementById('tasksList');
  const count = document.getElementById('task-count');
  if(!list) return;
  const tasks = Object.values(activeTasks);
  if(count) count.textContent = tasks.filter(t => t.status === 'running').length;
  list.innerHTML = '';
  tasks.reverse().forEach(t => {
    const it = document.createElement('div');
    it.className = `tli ${t.status === 'failed' ? 're' : ''}`;
    it.innerHTML = `
      <div style="display:flex;justify-content:space-between">
        <span class="ttm">${t.task_id}</span>
        <span class="asev ${t.status || 'ok'}">${(t.status || 'DONE').toUpperCase()}</span>
      </div>
      <div class="tcnt">${t.command || t.tool}</div>
    `;
    list.appendChild(it);
  });
}

function handleNexusUpdate(msg) {
  const event = msg.event;
  const data = msg.data;
  if(event === 'status') {
    addSiemLog(`[NEXUS] Engine status: ${data.status.toUpperCase()}`);
    if(data.status === 'planning') addMsg("🔄 System Status: PLANNING", 'ai');
    if(data.status === 'observing') addMsg("🔄 System Status: OBSERVING", 'ai');
    if(data.status === 'reflecting') addMsg("🔄 System Status: REFLECTING", 'ai');
  } else if(event === 'step_start') {
    addSiemLog(`[NEXUS] Executing: ${data.command}`, false);
    addMsg(`⚙️ Executing Task #${data.step_id}<br><code style="color:var(--primary)">${data.command}</code>`, 'ai');
  } else if(event === 'step_end') {
    addSiemLog(`[NEXUS] Task Complete: ${data.status.toUpperCase()}`);
    if(data.output) {
       addMsg(`✅ Task #${data.step_id} Complete (${data.status})<br><pre style="font-size:10px;background:#000;padding:5px">${data.output.substring(0, 500)}...</pre>`, 'ai');
    }
  } else if(event === 'findings') {
    if(data.findings && data.findings.length > 0) {
       let fmsg = "💡 **New Intelligence Discovered:**<br><ul>";
       data.findings.forEach(f => {
         addSiemLog(`[INTEL] ${f}`, false);
         fmsg += `<li>${f}</li>`;
       });
       fmsg += "</ul>";
       addMsg(fmsg, 'ai');
    }
  } else if(event === 'mission_complete') {
    const s = data.state;
    addSiemLog(`[NEXUS] MISSION ACCOMPLISHED: ${s.status.toUpperCase()}`, s.status === 'failed');
    addMsg(`🏁 **MISSION ACCOMPLISHED**<br>Status: ${s.status.toUpperCase()}<br>Evidence Found: ${s.evidence?.length || 0}`, 'ai');
  } else if(event === 'error') {
    addMsg(`⚠️ **Mission Error:** ${data.error}`, 'ai');
  }
}

// ════════════════════════════════════════════════
// UI FUNCTIONS
// ════════════════════════════════════════════════
function showTab(id) {
  document.querySelectorAll('.tc').forEach(c => c.classList.remove('on'));
  const target = document.getElementById(`content-${id}`);
  if(target) target.classList.add('on');
  document.querySelectorAll('.ni').forEach(n => n.classList.remove('on'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('on'));
  const tab = document.getElementById(`tab-${id}`);
  if(tab) tab.classList.add('on');
}

function setModel(m) {
  cfg.model = m;
  const lbl = document.getElementById('ai-provider');
  const modLbl = document.getElementById('model-lbl');
  if(lbl) lbl.textContent = m.toUpperCase();
  if(modLbl) modLbl.textContent = m.toUpperCase();
  
  document.querySelectorAll('.mchip, .cmb').forEach(el => el.classList.remove('on'));
  const btnId = `cm-${m[0]}`;
  const btn = document.getElementById(btnId);
  if(btn) btn.classList.add('on');
}

function addSiemLog(text, isDanger=false) {
  const log = document.getElementById('siem-log');
  const tline = document.getElementById('timeline');
  const ts = new Date().toLocaleTimeString('fr-FR');
  if(log) {
    const line = document.createElement('div');
    line.className = 'tl';
    line.innerHTML = `<span class="tdm">[${ts}]</span> <span class="${isDanger ? 'tr' : 'tg'}">${text}</span>`;
    log.appendChild(line);
    log.scrollTop = log.scrollHeight;
  }
  if(tline) {
    const it = document.createElement('div');
    it.className = `tli ${isDanger?'re':''}`;
    it.innerHTML = `<span class="ttm">${ts}</span><span class="tcnt">${text}</span>`;
    tline.prepend(it);
  }
}

async function updateStats() {
  const r = await apiCall('/api/dashboard/stats');
  if(r) {
    if(document.getElementById('m-threats')) document.getElementById('m-threats').textContent = r.threats_active;
    if(document.getElementById('m-hosts')) document.getElementById('m-hosts').textContent = r.hosts_monitored;
    if(document.getElementById('m-blocked')) document.getElementById('m-blocked').textContent = r.attacks_blocked;
    if(document.getElementById('m-cve')) document.getElementById('m-cve').textContent = r.cve_analyzed;
  }
}

async function fetchLearningLog() {
  const r = await apiCall('/api/ai/learning-log');
  const log = document.getElementById('learn-log');
  if(r && r.log && log) {
    log.innerHTML = '';
    r.log.forEach(msg => {
      const line = document.createElement('div');
      line.className = 'tl';
      line.innerHTML = `<span style="color:var(--cyan)">[LOG]</span> ${msg}`;
      log.appendChild(line);
    });
    log.scrollTop = log.scrollHeight;
  }
}

async function loadAlerts() {
  const r = await apiCall('/api/alerts');
  const list = document.getElementById('alertsList');
  if(r && r.alerts && list) {
    list.innerHTML = '';
    r.alerts.forEach(a => {
      const div = document.createElement('div');
      div.className = `arow ${a.severity}`;
      div.onclick = () => analyzeAlert(a.description);
      div.innerHTML = `<span class="asev ${a.severity}">${a.severity.toUpperCase()}</span><span class="atm">${a.timestamp.substring(11,19)}</span><span class="aip">${a.source_ip}</span><span class="amsg">${a.description}</span>`;
      list.appendChild(div);
    });
  }
}

function initRealTimeData() {
  setInterval(() => {
    if(cfg.backendOnline) {
      updateStats();
      fetchLearningLog();
    }
  }, 5000);
}

async function checkKaliTools() {
  const data = await apiCall('/api/dashboard/stats');
  if(data && data.kali_tools) {
    for(const [tool, ok] of Object.entries(data.kali_tools)) {
      let tid = `kt-${tool}`;
      if(tool === 'metasploit') tid = 'kt-msf';
      const el = document.getElementById(tid);
      if(el) el.classList.toggle('active', ok);
    }
  }
}

async function runTerm(type) {
  const inpId = type === 'recon' ? 'term-in' : 'pentest-in';
  const termId = type === 'recon' ? 'recon-term' : 'pentest-term';
  const btnId = type === 'recon' ? 'term-btn' : 'pentest-btn';
  const inp = document.getElementById(inpId);
  const term = document.getElementById(termId);
  const btn = document.getElementById(btnId);
  const cmd = inp.value.trim();
  if(!cmd) return;
  const line = document.createElement('div');
  line.className = 'tl';
  line.innerHTML = `<span class="tc2">┌──(root㉿kali)-[~]</span><br><span class="tc2">└─#</span> <span class="twh">${cmd}</span>`;
  term.appendChild(line);
  inp.value = '';
  btn.disabled = true;
  const res = await apiCall('/api/terminal/exec', 'POST', { command: cmd });
  if(res) {
    const out = document.createElement('div');
    out.className = 'tl';
    out.style.whiteSpace = 'pre-wrap';
    out.textContent = res.output || "No output.";
    term.appendChild(out);
  }
  term.scrollTop = term.scrollHeight;
  btn.disabled = false;
}

async function sendChat() {
  const inp = document.getElementById('ci-inp');
  const msg = inp.value.trim();
  if(!msg || busy) return;
  addMsg(msg, 'u');
  inp.value = '';
  busy = true;
  const loading = addMsg('...', 'ai');
  const res = await apiCall('/api/ai/chat', 'POST', { message: msg, model: cfg.model });
  if(res && res.response) {
    loading.innerHTML = res.response.replace(/\n/g, '<br>');
  }
  busy = false;
}

function addMsg(txt, role) {
  const box = document.getElementById('cmsgs');
  if(!box) return null;
  const m = document.createElement('div');
  m.className = `msg ${role}`;
  m.innerHTML = `<div class="mav ${role}">${role==='ai'?'🤖':'👤'}</div><div class="mbub ${role}">${txt}</div>`;
  box.appendChild(m);
  box.scrollTop = box.scrollHeight;
  return m.querySelector('.mbub');
}

async function loadCVEFeed() {
  const list = document.getElementById('exploit-list');
  if(!list) return;
  list.innerHTML = '⏳ Sync NVD...';
  const data = await apiCall('/api/threat/cve-feed');
  if(data && data.cves) {
    list.innerHTML = '';
    data.cves.forEach(cve => {
      const card = document.createElement('div');
      card.className = 'arow';
      card.style.flexDirection = 'column';
      card.innerHTML = `<div><span class="asev critical">${cve.id}</span></div><div style="font-size:11px">${cve.description}</div>`;
      list.appendChild(card);
    });
  }
}

function buildExploits() { loadCVEFeed(); }

async function apiCall(endpoint, method='GET', body=null) {
  if(!cfg.backendOnline) return null;
  const opts = {
    method,
    headers: { 'Authorization': `Bearer ${cfg.token}`, 'Content-Type': 'application/json' }
  };
  if(body) opts.body = JSON.stringify(body);
  try {
    const r = await fetch(`${cfg.apiUrl}${endpoint}`, opts);
    return await r.json();
  } catch(e) { return null; }
}

function openModal() { document.getElementById('apiModal').classList.add('on'); }
function closeModal() { document.getElementById('apiModal').classList.remove('on'); }
function qc(txt) { const inp = document.getElementById('ci-inp'); if(inp) { inp.value = txt; sendChat(); } }
function ckd(e) { if(e.key==='Enter' && !e.shiftKey) { e.preventDefault(); sendChat(); } }
function analyzeAlert(txt) { qc(`Analyse cette alerte : ${txt}`); }

async function runNmap() {
  const target = document.getElementById('target-in').value || '127.0.0.1';
  const type = document.getElementById('scan-type').value || 'quick';
  const consoleEl = document.getElementById('recon-term');
  if(!consoleEl) return;
  consoleEl.innerHTML = `<div class="tl tdm">Starting ${type} Nmap scan...</div>`;
  apiCall('/api/red/nmap', 'POST', { target, scan_type: type }).then(res => {
    if(res) consoleEl.innerHTML = `<div class="tl twh" style="white-space:pre-wrap">${res.output}</div>`;
  });
}
