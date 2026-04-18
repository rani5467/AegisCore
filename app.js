// ════════════════════════════════════════════════
// CYBER AI AGENT — SOC DASHBOARD JS
// ════════════════════════════════════════════════

let cfg = {
  apiUrl: 'http://localhost:8000',
  model: 'claude',
  team: 'red',
  claudeKey: '', deepseekKey: '', geminiKey: '',
  token: '', backendOnline: false
};

let busy = false;
let chatHist = [];

// ════════════════════════════════════════════════
// CORE INIT
// ════════════════════════════════════════════════
window.onload = () => {
  loadConfig();
  // Clock
  setInterval(() => {
    document.getElementById('clock').textContent = new Date().toLocaleTimeString('fr-FR', {hour12:false});
  }, 1000);

  // Initialize UI components
  buildExploits();
  
  // Start background processes and real data fetching
  initRealTimeData();
  
  // Try to connect
  tryConnectBackend();
  
  // Default tab
  setTimeout(() => showTab('dashboard'), 100);
};

// ════════════════════════════════════════════════
// CONFIG & LOCAL STORAGE
// ════════════════════════════════════════════════
function loadConfig() {
  try {
    const s = localStorage.getItem('cyberai_cfg');
    if(s) {
      Object.assign(cfg, JSON.parse(s));
      updateUI();
    }
  } catch(e) { console.error("Config load error", e); }
}

function saveConfig() {
  cfg.apiUrl = document.getElementById('apiUrl').value.trim();
  cfg.claudeKey = document.getElementById('claudeKey').value.trim();
  cfg.deepseekKey = document.getElementById('deepseekKey').value.trim();
  cfg.geminiKey = document.getElementById('geminiKey').value.trim();
  cfg.model = document.getElementById('modelSel').value;
  
  localStorage.setItem('cyberai_cfg', JSON.stringify(cfg));
  setModel(cfg.model);
  closeModal();
  tryConnectBackend();
}

function updateUI() {
  document.getElementById('apiUrl').value = cfg.apiUrl || 'http://localhost:8000';
  document.getElementById('claudeKey').value = cfg.claudeKey || '';
  document.getElementById('deepseekKey').value = cfg.deepseekKey || '';
  document.getElementById('geminiKey').value = cfg.geminiKey || '';
  document.getElementById('modelSel').value = cfg.model || 'claude';
  setModel(cfg.model);
}

// ════════════════════════════════════════════════
// BACKEND COMM
// ════════════════════════════════════════════════
async function tryConnectBackend() {
  const statusEl = document.getElementById('connStatus');
  const barEl = document.getElementById('apiBar');
  
  try {
    const resp = await fetch(`${cfg.apiUrl}/api/health`, { signal: AbortSignal.timeout(3000) });
    if(resp.ok) {
      cfg.backendOnline = true;
      if(statusEl) statusEl.textContent = "✅ Backend Kali Linux connecté — " + cfg.apiUrl;
      if(barEl) {
        barEl.className = "api-bar connected";
        barEl.textContent = `✅ Backend Kali Linux connecté — ${cfg.apiUrl} — Outils prêts`;
      }
      
      const bst = document.getElementById('backend-status-term');
      if(bst) { bst.style.color = "var(--green)"; bst.textContent = "Connecté — " + cfg.apiUrl; }
      
      const bml = document.getElementById('backend-ml');
      if(bml) { bml.style.color = "var(--green)"; bml.textContent = "Connecté"; }

      await loginBackend();
      checkKaliTools();
    }
  } catch(e) {
    cfg.backendOnline = false;
    if(statusEl) statusEl.textContent = "❌ Backend déconnecté. Lancez: python3 cyberai_backend.py";
    if(barEl) {
      barEl.className = "api-bar";
      barEl.textContent = "⚠️ Backend non connecté — Mode démo. Cliquez pour configurer.";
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

async function apiCall(endpoint, method='GET', body=null) {
  if(!cfg.backendOnline) return null;
  const opts = {
    method,
    headers: {
      'Authorization': `Bearer ${cfg.token}`,
      'Content-Type': 'application/json'
    }
  };
  if(body) opts.body = JSON.stringify(body);
  try {
    const r = await fetch(`${cfg.apiUrl}${endpoint}`, opts);
    return await r.json();
  } catch(e) { return null; }
}

async function testConnection() {
  const statusEl = document.getElementById('connStatus');
  statusEl.textContent = "⏳ Tentative de connexion...";
  await tryConnectBackend();
}

// ════════════════════════════════════════════════
// UI TABS & NAVIGATION
// ════════════════════════════════════════════════
function showTab(id) {
  // Hide all contents
  document.querySelectorAll('.tc').forEach(c => c.classList.remove('on'));
  // Show target
  const target = document.getElementById(`content-${id}`);
  if(target) target.classList.add('on');
  
  // Update sidebar
  document.querySelectorAll('.ni').forEach(n => n.classList.remove('on'));
  const nav = Array.from(document.querySelectorAll('.ni')).find(n => n.getAttribute('onclick')?.includes(`'${id}'`));
  if(nav) nav.classList.add('on');

  // Update tabs
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('on'));
  const tab = document.getElementById(`tab-${id}`);
  if(tab) tab.classList.add('on');
}

function setModel(m) {
  cfg.model = m;
  document.querySelectorAll('.mchip').forEach(c => c.classList.remove('on'));
  document.querySelectorAll('.cmb').forEach(b => b.classList.remove('on'));
  
  const chip = document.getElementById(`chip-${m[0]}`);
  if(chip) chip.classList.add('on');
  
  const cmb = document.getElementById(`cm-${m[0]}`);
  if(cmb) cmb.classList.add('on');
  
  document.getElementById('model-lbl').textContent = m.toUpperCase();
}

function setTeam(t) {
  cfg.team = t;
  document.querySelectorAll('.tsw').forEach(s => s.classList.remove('on'));
  const btn = document.getElementById(`tsw-${t[0]}`);
  if(btn) btn.classList.add('on');
}

// ════════════════════════════════════════════════
// MODALS
// ════════════════════════════════════════════════
function openModal() { document.getElementById('apiModal').classList.add('on'); }
function closeModal() { document.getElementById('apiModal').classList.remove('on'); }

// Function definitions to pull real data from the backend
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
      list.innerHTML += `<div class="arow ${a.severity}" onclick="analyzeAlert(this)"><span class="asev ${a.severity}">${a.severity.toUpperCase()}</span><span class="atm">${a.timestamp.substring(11,19)}</span><span class="aip">${a.source_ip}</span><span class="amsg">${a.description}</span></div>`;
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
  
  setTimeout(() => { if(cfg.backendOnline) loadAlerts(); }, 1000);

  // Initialize WebSocket for Live Events
  const wsUrl = cfg.apiUrl.replace('http', 'ws') + '/ws/client_' + Math.floor(Math.random()*1000);
  const ws = new WebSocket(wsUrl);
  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data);
      if(msg.type === 'alert') {
        loadAlerts();
        addSiemLog(`[ALERT] ${msg.data.description}`, true);
      } else if (msg.type === 'scan_complete') {
        addSiemLog(`[SCAN] Scan completed on ${msg.data.target}`);
      }
    } catch(e){}
  };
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

// ════════════════════════════════════════════════
// KALI TOOLS MGT
// ════════════════════════════════════════════════
async function checkKaliTools() {
  const data = await apiCall('/api/dashboard/stats');
  if(data && data.kali_tools) {
    for(const [tool, ok] of Object.entries(data.kali_tools)) {
      // Find element or map generic names
      let tid = `kt-${tool}`;
      if(tool === 'metasploit') tid = 'kt-msf';
      const el = document.getElementById(tid);
      if(el) {
        el.classList.toggle('active', ok);
      }
    }
  }
}

function launchKali(tool) {
  showTab('pentest');
  injectCmd(`${tool} -h`);
}

function injectCmd(cmd) {
  const inp = document.getElementById('pentest-in');
  if(inp) {
    inp.value = cmd;
    inp.focus();
  }
}

// ════════════════════════════════════════════════
// TERMINAL LOGIC
// ════════════════════════════════════════════════
async function runTerm(type) {
  const inpId = type === 'recon' ? 'term-in' : 'pentest-in';
  const termId = type === 'recon' ? 'recon-term' : 'pentest-term';
  const btnId = type === 'recon' ? 'term-btn' : 'pentest-btn';
  
  const inp = document.getElementById(inpId);
  const term = document.getElementById(termId);
  const btn = document.getElementById(btnId);
  
  const cmd = inp.value.trim();
  if(!cmd) return;
  
  // Add line to term
  const line = document.createElement('div');
  line.className = 'tl';
  line.innerHTML = `<span class="tc2">┌──(root㉿kali)-[~]</span><br><span class="tc2">└─#</span> <span class="twh">${cmd}</span>`;
  term.appendChild(line);
  
  inp.value = '';
  btn.disabled = true;
  
  if(!cfg.backendOnline) {
    const err = document.createElement('div');
    err.className = 'tl tr';
    err.textContent = "Error: Backend not connected. Running in simulation mode...";
    term.appendChild(err);
    setTimeout(() => {
      const res = document.createElement('div');
      res.className = 'tl tdm';
      res.textContent = `Simulation response for: ${cmd}\nPlease launch the backend to execute real Kali Linux tools.`;
      term.appendChild(res);
      term.scrollTop = term.scrollHeight;
      btn.disabled = false;
    }, 1000);
    return;
  }
  
  // REAL EXEC
  const res = await apiCall('/api/terminal/exec', 'POST', { command: cmd });
  if(res) {
    const out = document.createElement('div');
    out.className = 'tl';
    out.style.whiteSpace = 'pre-wrap';
    out.textContent = res.output || "No output.";
    term.appendChild(out);
  } else {
    const err = document.createElement('div');
    err.className = 'tl tr';
    err.textContent = "Execution failed or timed out.";
    term.appendChild(err);
  }
  
  term.scrollTop = term.scrollHeight;
  btn.disabled = false;
}

// ════════════════════════════════════════════════
// AI CHAT CORE
// ════════════════════════════════════════════════
async function sendChat() {
  const inp = document.getElementById('ci-inp');
  const msg = inp.value.trim();
  if(!msg || busy) return;
  
  addMsg(msg, 'u');
  inp.value = '';
  busy = true;
  
  const loading = addMsg('...', 'ai');
  
  if(!cfg.backendOnline) {
    setTimeout(() => {
      loading.textContent = "Je suis actuellement en mode OFFLINE (Backend non détecté).\n\nPour une analyse réelle et des scans Kali Linux, veuillez lancer 'cyberai_backend.py' et configurer l'URL dans les paramètres ⚙️.";
      busy = false;
    }, 800);
    return;
  }
  
  const res = await apiCall('/api/ai/chat', 'POST', { message: msg, model: cfg.model });
  if(res && res.response) {
    loading.innerHTML = formatAI(res.response);
  } else {
    loading.textContent = "Erreur de communication avec l'intelligence artificielle.";
  }
  
  busy = false;
}

function addMsg(txt, role) {
  const box = document.getElementById('cmsgs');
  const m = document.createElement('div');
  m.className = `msg ${role}`;
  m.innerHTML = `<div class="mav ${role}">${role==='ai'?'🤖':'👤'}</div><div class="mbub ${role}">${txt}</div>`;
  box.appendChild(m);
  box.scrollTop = box.scrollHeight;
  return m.querySelector('.mbub');
}

function formatAI(txt) {
  return txt.replace(/```(bash|sh|linux)([\s\S]*?)```/g, '<div class="term" style="margin:10px 0;height:auto">$2</div>')
            .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
            .replace(/\n/g, '<br>');
}

function qc(txt) {
  document.getElementById('ci-inp').value = txt;
  sendChat();
}

function ckd(e) { if(e.key==='Enter' && !e.shiftKey) { e.preventDefault(); sendChat(); } }

// ════════════════════════════════════════════════
// EXPLOITS & THREAT
// ════════════════════════════════════════════════
async function loadCVEFeed() {
  const list = document.getElementById('exploit-list');
  list.innerHTML = '⏳ Synchronisation NVD...';
  const data = await apiCall('/api/threat/cve-feed');
  if(data && data.cves) {
    list.innerHTML = '';
    data.cves.forEach(cve => {
      const card = document.createElement('div');
      card.className = 'arow';
      card.style.flexDirection = 'column';
      card.style.alignItems = 'flex-start';
      card.innerHTML = `
        <div style="display:flex;width:100%;justify-content:space-between">
          <span class="asev critical">${cve.id}</span>
          <span class="cscore c">CVSS ${cve.cvss}</span>
        </div>
        <div style="margin-top:10px;font-size:11px">${cve.description}</div>
      `;
      list.appendChild(card);
    });
  }
}

function buildExploits() {
  loadCVEFeed();
}

async function checkIOC() {
  const inp = document.getElementById('ioc-input');
  const list = document.getElementById('ioc-list');
  if(!inp || !list) return;
  const val = inp.value.trim();
  if(!val) return;
  
  list.innerHTML = '⏳ Vérification VirusTotal en cours...';
  apiCall(`/api/threat/ioc-check/${val}`).then(data => {
    list.innerHTML = '';
    if(data.error) {
      list.innerHTML = `<div style="color:var(--red);padding:10px">${data.error}</div>`;
      return;
    }
    const isBad = data.stats && data.stats.malicious > 0 ? 'critical' : 'ok';
    const tag = data.stats && data.stats.malicious > 0 ? `${data.stats.malicious} moteurs ont détecté cette IOC` : 'Clean';
    const row = document.createElement('div');
    row.className = `arow ${isBad}`;
    row.innerHTML = `<span class="asev ${isBad}">${isBad.toUpperCase()}</span><span class="aip">${data.indicator || val}</span><span class="amsg">${tag}</span>`;
    list.appendChild(row);
  });
}

async function generateReport() {
  alert("Demande de génération du rapport PDF...");
  try {
      const r = await fetch(`${cfg.apiUrl}/api/report/generate`, {
        method: 'POST',
        headers: { 'Authorization': `Bearer ${cfg.token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: "pentest", target: "Live Network", findings: [] })
      });
      if(r.ok) {
          const blob = await r.blob();
          if(blob.type === "application/pdf") {
              const url = window.URL.createObjectURL(blob);
              const a = document.createElement('a');
              a.style.display = 'none';
              a.href = url;
              a.download = `cyberai_report.pdf`;
              document.body.appendChild(a);
              a.click();
              window.URL.revokeObjectURL(url);
          } else {
             alert('Erreur: Fpdf2 manquant sur le backend ou erreur inattendue.');
          }
      } else {
          alert('Erreur: le backend a renvoyé une exception.');
      }
  } catch(e) {
      alert("La requête PDF a échoué.");
  }
}

// Missing function 1
function analyzeLog() {
  const val = prompt("Entrez une ligne de log système à analyser :");
  if(val) {
    apiCall('/api/blue/analyze-log', 'POST', { log: val }).then(res => {
      if(res && res.matches && res.matches.length > 0) {
        alert(`🚨 LOG MALVEILLANT ! Type: ${res.matches[0].type}`);
      } else {
        alert("✅ Log sain.");
      }
    });
  }
}

// Missing function 2
function analyzeAlert(el) {
  qc(`Analyse cette alerte SOC pour comprendre l'objectif de l'attaquant et donner le plan de confinement : ${el.innerText}`);
}

// Missing function 3
function runNmap() {
  const target = document.getElementById('target-in').value || '127.0.0.1';
  const type = document.getElementById('scan-type').value || 'quick';
  
  const consoleEl = document.getElementById('recon-term');
  const portsEl = document.getElementById('ports-panel');
  if(!consoleEl) return;
  consoleEl.innerHTML = `<div class="tl tdm">Starting ${type} Nmap scan on ${target}...</div>`;
  if(portsEl) portsEl.innerHTML = '<span class="tdm">Scanning...</span>';
  
  apiCall('/api/red/nmap', 'POST', { target, scan_type: type }).then(res => {
    if(res) {
      consoleEl.innerHTML = `<div class="tl twh" style="white-space:pre-wrap">${res.output}</div>`;
      if(portsEl && res.ports) {
         portsEl.innerHTML = res.ports.map(p => `<div><span style="color:var(--cyan)">PORT ${p.port}/${p.protocol}</span> - ${p.state} - <span style="color:var(--gold)">${p.service}</span></div>`).join('');
      } else {
         portsEl.innerHTML = '<span class="tdm">No open ports found.</span>';
      }
    } else {
      consoleEl.innerHTML = `<div class="tl tr">Scan failed or Backend offline.</div>`;
    }
  });
}

function runNikto() {
  const target = document.getElementById('target-in').value || '127.0.0.1';
  const consoleEl = document.getElementById('recon-term');
  if(!consoleEl) return;
  consoleEl.innerHTML = `<div class="tl tdm">Starting Nikto Web Scanner on ${target}...</div>`;
  apiCall('/api/red/nikto', 'POST', { target }).then(res => {
    if(res) {
      consoleEl.innerHTML = `<div class="tl twh" style="white-space:pre-wrap">${res.output}</div>`;
    } else {
      consoleEl.innerHTML = `<div class="tl tr">Scan failed.</div>`;
    }
  });
}

function runSQLmap() {
  const target = document.getElementById('target-in').value || '127.0.0.1';
  const consoleEl = document.getElementById('recon-term');
  if(!consoleEl) return;
  consoleEl.innerHTML = `<div class="tl tdm">Starting SQLmap Vulnerability Scanner on ${target}...</div>`;
  apiCall('/api/red/sqlmap', 'POST', { target, options: "dbs" }).then(res => {
    if(res) {
      consoleEl.innerHTML = `<div class="tl twh" style="white-space:pre-wrap">${res.output}</div>`;
    } else {
      consoleEl.innerHTML = `<div class="tl tr">Scan failed.</div>`;
    }
  });
}

function runGobuster() {
  const target = document.getElementById('target-in').value || '127.0.0.1';
  const consoleEl = document.getElementById('recon-term');
  if(!consoleEl) return;
  consoleEl.innerHTML = `<div class="tl tdm">Starting Gobuster Directory Fuzzer on ${target}...</div>`;
  apiCall('/api/red/gobuster', 'POST', { target }).then(res => {
    if(res) {
      consoleEl.innerHTML = `<div class="tl twh" style="white-space:pre-wrap">${res.output}</div>`;
    } else {
      consoleEl.innerHTML = `<div class="tl tr">Scan failed.</div>`;
    }
  });
}

function runWhatWeb() {
  const target = document.getElementById('target-in').value || '127.0.0.1';
  const consoleEl = document.getElementById('recon-term');
  if(!consoleEl) return;
  consoleEl.innerHTML = `<div class="tl tdm">Starting WhatWeb Fingerprinting on ${target}...</div>`;
  apiCall('/api/red/whatweb', 'POST', { target }).then(res => {
    if(res) {
      consoleEl.innerHTML = `<div class="tl twh" style="white-space:pre-wrap">${res.output}</div>`;
    } else {
      consoleEl.innerHTML = `<div class="tl tr">Scan failed.</div>`;
    }
  });
}
