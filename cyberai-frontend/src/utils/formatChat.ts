import DOMPurify from 'dompurify';

function escapeHtml(t: string): string {
  return t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

export function formatText(t: string): string {
  if (!t) return '';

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
    .replace(/<\|think\|>([\s\S]*?)<\/\|think\|>/g, '<div class="bg-nexus-blue/5 border-l-2 border-nexus-blue p-3 my-2 text-[10px] italic text-nexus-blue/80 bg-slate-900/40 rounded-r-lg group/think relative overflow-hidden"><div class="absolute inset-0 bg-gradient-to-r from-nexus-blue/5 to-transparent pointer-events-none"></div><div class="font-black text-[8px] uppercase tracking-widest mb-1 opacity-60 flex items-center gap-2"><div class="w-1.5 h-1.5 rounded-full bg-nexus-blue animate-ping"></div>🧠 Neural Reasoning</div>$1</div>')
    .replace(/<\|think\|>([\s\S]*?)$/g, '<div class="bg-nexus-blue/5 border-l-2 border-nexus-blue p-3 my-2 text-[10px] italic text-nexus-blue/80 bg-slate-900/40 rounded-r-lg group/think relative overflow-hidden"><div class="absolute inset-0 bg-gradient-to-r from-nexus-blue/5 to-transparent pointer-events-none"></div><div class="font-black text-[8px] uppercase tracking-widest mb-1 opacity-60 flex items-center gap-2"><div class="w-1.5 h-1.5 rounded-full bg-nexus-blue animate-ping"></div>🧠 Neural Reasoning (Streaming...)</div>$1</div>')
    .replace(/```(\w*)\n?([\s\S]*?)```/g, (_, lang, code: string) => {
      return `<div class="bg-black/90 border border-slate-800 rounded-xl p-4 my-4 font-mono text-[11px] text-cyber-lime relative group shadow-2xl overflow-hidden">
        <div class="absolute top-0 right-0 p-2 text-[8px] font-black text-slate-700 uppercase tracking-widest">${lang || 'console'}</div>
        <pre class="custom-scrollbar overflow-x-auto">${escapeHtml(code.trim())}</pre>
      </div>`;
    })
    .replace(/\*\*(.*?)\*\*/g, '<strong class="text-white font-bold tracking-tight text-[15px]">$1</strong>')
    .replace(/`([^`]+)`/g, '<code class="bg-slate-800/80 px-1.5 py-0.5 rounded text-cyan-400 font-mono text-[12px] border border-slate-700/50">$1</code>')
    .replace(/\n/g, '<br>');
}

export function sanitizeHtml(html: string): string {
  return DOMPurify.sanitize(formatText(html));
}
