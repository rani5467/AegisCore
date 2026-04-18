import React, { useState, useEffect, useRef } from 'react';
import { MessageSquare, Brain, Send, Zap, Shield, Search, Terminal, AlertCircle, CheckCircle } from 'lucide-react';

const QUICK_CMDS = [
  { label: '🔍 Scan Network', msg: 'Perform a comprehensive Nmap -A -sV scan on 192.168.1.0/24 and identify exploitable vulnerabilities', red: true },
  { label: '💥 Critical CVEs', msg: 'Analyze critical CVEs from 2024, list available Kali exploits and Metasploit commands', red: true },
  { label: '🚨 Analyze Alerts', msg: "Analyze active SOC alerts, classify by MITRE ATT&CK, and provide an IR plan with commands" },
  { label: '🛡️ Linux Hardening', msg: 'Complete Linux hardening guide: iptables, fail2ban, secure SSH, Lynis audit, Suricata IDS' },
];

function formatText(t) {
  if (!t) return '';
  
  // Mission Report Card
  if (t.includes('Mission completed with status:')) {
    const status = t.includes('status: complete') ? 'complete' : 'failed';
    const evidenceMatch = t.match(/Collected (\d+) pieces of evidence/);
    const count = evidenceMatch ? evidenceMatch[1] : '0';
    
    return `<div class="bg-slate-900 border ${status === 'complete' ? 'border-cyber-lime/40' : 'border-alert-red/40'} rounded-2xl p-5 my-4 shadow-2xl relative overflow-hidden group">
      <div class="absolute top-0 right-0 p-4 opacity-5 group-hover:opacity-20 transition-opacity">
        ${status === 'complete' ? '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path><polyline points="22 4 12 14.01 9 11.01"></polyline></svg>' : '<svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>'}
      </div>
      <div class="text-[10px] font-black uppercase tracking-[0.3em] ${status === 'complete' ? 'text-cyber-lime' : 'text-alert-red'} mb-3 flex items-center gap-2">
        <span class="w-2 h-2 rounded-full ${status === 'complete' ? 'bg-cyber-lime animate-pulse' : 'bg-alert-red'} shadow-[0_0_8px_currentColor]"></span>
        Mission Report: ${status.toUpperCase()}
      </div>
      <div class="text-sm text-white font-medium mb-4 leading-relaxed">${t.split('\n\n')[0]}</div>
      <div class="flex items-center gap-6 pt-4 border-t border-slate-800/50">
        <div class="flex flex-col">
          <span class="text-[9px] text-slate-500 uppercase font-black tracking-widest">Evidence</span>
          <span class="text-lg font-black ${count !== '0' ? 'text-nexus-blue' : 'text-slate-600'}">${count} Artifacts</span>
        </div>
        <div class="flex flex-col">
          <span class="text-[9px] text-slate-500 uppercase font-black tracking-widest">Protocol</span>
          <span class="text-lg font-black text-white">NEXUS V1</span>
        </div>
      </div>
    </div>`;
  }

  return t
    .replace(/<\|think\|>([\s\S]*?)(?:<\/\|think\|>|$)/g, '<div class="bg-nexus-blue/5 border-l-2 border-nexus-blue p-3 my-2 text-[10px] italic text-nexus-blue/80 bg-slate-900/40 rounded-r-lg group/think relative overflow-hidden"><div class="absolute inset-0 bg-gradient-to-r from-nexus-blue/5 to-transparent pointer-events-none"></div><div class="font-black text-[8px] uppercase tracking-widest mb-1 opacity-60 flex items-center gap-2"><div class="w-1.5 h-1.5 rounded-full bg-nexus-blue animate-ping"></div>🧠 Neural Reasoning</div>$1</div>')
    .replace(/```(\w*)\n?([\s\S]*?)```/g, (_, lang, code) => {
      return `<div class="bg-black/90 border border-slate-800 rounded-xl p-4 my-4 font-mono text-[11px] text-cyber-lime relative group shadow-2xl overflow-hidden">
        <div class="absolute top-0 right-0 p-2 text-[8px] font-black text-slate-700 uppercase tracking-widest">${lang || 'console'}</div>
        <pre class="custom-scrollbar overflow-x-auto">${escapeHtml(code.trim())}</pre>
      </div>`;
    })
    .replace(/\*\*(.*?)\*\*/g, '<strong class="text-white font-bold tracking-tight text-[15px]">$1</strong>')
    .replace(/`([^`]+)`/g, '<code class="bg-slate-800/80 px-1.5 py-0.5 rounded text-cyan-400 font-mono text-[12px] border border-slate-700/50">$1</code>')
    .replace(/\n/g, '<br>');
}

function escapeHtml(t) { return t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

export default function AIChat({ call, model, config, backendOnline }) {
  const [messages, setMessages] = useState([
    {
      role: 'ai', text:
        `Sovereign AI Link Established.\n\nI am the **CyberAI Enterprise Agent**. I am currently monitoring the local network for anomalies and preparing exploitation strategies for authorized assets.`
    }
  ]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const endRef = useRef(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const sendMsg = async (text) => {
    const msg = text || input.trim();
    if (!msg || busy) return;
    setInput('');
    setMessages(prev => [...prev, { role: 'user', text: msg }]);
    setBusy(true);

    try {
      const r = await call('/api/ai/chat', 'POST', { message: msg, model });
      let replyText = '';
      
      if (r?.response) {
        const thoughtPrefix = r.thought ? `<|think|>${r.thought}</|think|>\n\n` : '';
        replyText = thoughtPrefix + r.response;
        
        if (r.execution) {
          const res = r.execution;
          replyText += `\n\n**Execution Log Output:**\n\`\`\`bash\n${res.output || 'No output detected.'}\n\`\`\``;
        }
      } else if (r?.error || r?.message) {
        // Backend returned a specific error
        const thoughtPrefix = r.thought ? `<|think|>${r.thought}</|think|>\n\n` : '';
        replyText = thoughtPrefix + `⚠️ **NEXUS Execution Blocked**\n\n**Reason:** ${r.error || r.message}\n\nPlease verify mission parameters or target authorization.`;
      } else {
        replyText = '⚠️ **Neural Bridge Failure**: No response from local engine. Verify Ollama & Kali MCP status.';
      }

      setMessages(prev => [...prev, { role: 'ai', text: replyText }]);
    } catch (e) {
      setMessages(prev => [...prev, { role: 'ai', text: `❌ **Connection Integrity Compromised**: Failed to sync with AI Core. Check backend status at port 8000.` }]);
    }

    setBusy(false);
  };


  return (
    <div className="h-full flex flex-col bg-deep/50 backdrop-blur-xl">
      
      {/* Messages Area */}
      <div className="flex-1 overflow-y-auto p-4 space-y-6 custom-scrollbar">
        {messages.map((m, i) => (
          <div key={i} className={`flex flex-col ${m.role === 'user' ? 'items-end' : 'items-start'}`}>
            <div className={`flex items-center gap-2 mb-1`}>
                {m.role === 'ai' && <Brain className="w-3 h-3 text-nexus-blue" />}
                <span className="text-[10px] font-bold text-text-dim uppercase tracking-widest">
                    {m.role === 'ai' ? 'Neural Link' : 'Admin'}
                </span>
            </div>
            <div className={`max-w-[90%] p-4 rounded-2xl text-sm leading-relaxed ${
              m.role === 'user' 
                ? 'bg-nexus-blue text-white shadow-lg shadow-nexus-blue/10' 
                : 'bg-panel/60 border border-slate-800/80 text-text-main shadow-xl'
            }`}>
              <div dangerouslySetInnerHTML={{ __html: formatText(m.text) }} />
            </div>
          </div>
        ))}
        {busy && (
          <div className="flex flex-col items-start animate-pulse">
            <div className="flex items-center gap-2 mb-1 text-nexus-blue">
               <Zap className="w-3 h-3 animate-bounce" />
               <span className="text-[10px] font-bold uppercase tracking-widest">Gemma 4 Processing...</span>
            </div>
            <div className="w-12 h-6 bg-panel rounded-full flex items-center justify-center gap-1">
               <div className="w-1.5 h-1.5 bg-nexus-blue rounded-full animate-bounce [animation-delay:-0.3s]"></div>
               <div className="w-1.5 h-1.5 bg-nexus-blue rounded-full animate-bounce [animation-delay:-0.15s]"></div>
               <div className="w-1.5 h-1.5 bg-nexus-blue rounded-full animate-bounce"></div>
            </div>
          </div>
        )}
        <div ref={endRef} />
      </div>

      {/* Quick Access Grid */}
      <div className="p-4 border-t border-slate-800/50 bg-slate-900/30">
        <div className="text-[9px] font-bold text-slate-500 uppercase tracking-[0.2em] mb-3">Tactical Presets</div>
        <div className="grid grid-cols-2 gap-2">
          {QUICK_CMDS.map((qc, i) => (
            <button key={i} onClick={() => sendMsg(qc.msg)} className="text-[10px] text-left p-2 bg-panel/40 border border-slate-800/50 rounded-lg text-text-dim hover:text-white hover:border-nexus-blue/40 transition-all truncate">
              {qc.label}
            </button>
          ))}
        </div>
      </div>

      {/* Input Area */}
      <div className="p-4 shrink-0">
        <div className="relative group">
          <textarea
            value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMsg(); } }}
            placeholder="Command input..."
            rows={2}
            className="w-full bg-ink/80 border border-slate-800 text-white p-4 pr-12 rounded-2xl focus:border-nexus-blue focus:ring-1 focus:ring-nexus-blue/20 outline-none transition-all resize-none shadow-2xl placeholder:text-slate-600 text-sm"
          />
          <button 
            className={`absolute bottom-4 right-4 p-2 rounded-lg transition-all ${input.trim() ? 'bg-nexus-blue text-white shadow-lg shadow-nexus-blue/20 rotate-0' : 'text-slate-700 rotate-45'}`}
            onClick={() => sendMsg()}
            disabled={busy || !input.trim()}
          >
            <Send className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );
}
