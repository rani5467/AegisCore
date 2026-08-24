import React, { useState, useEffect, useRef, useCallback } from 'react';
import { Brain, Send, Zap, ChevronDown, ChevronUp } from 'lucide-react';
import { motion, AnimatePresence } from 'framer-motion';
import { sanitizeHtml } from '../utils/formatChat';
import MissionStatusBar from './MissionStatusBar';
import QuickCommands from './QuickCommands';
import ChatInput from './ChatInput';

interface AIChatProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
  model?: string;
  config?: Record<string, any>;
  backendOnline?: boolean;
}

const AIChat: React.FC<AIChatProps> = ({ call, model, config, backendOnline }) => {
  const [messages, setMessages] = useState([
    {
      role: 'ai', text:
        `Sovereign AI Link Established.\n\nI am the **AegisCore Tactical Intelligence Engine**. I am currently monitoring the local network for anomalies and preparing exploitation strategies for authorized assets.`
    }
  ]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [activeMission, setActiveMission] = useState<any>(null);
  const [isAtBottom, setIsAtBottom] = useState(true);
  const [expandedOutputs, setExpandedOutputs] = useState<Record<number, boolean>>({});
  const endRef = useRef<HTMLDivElement>(null);

  const toggleOutput = useCallback((stepId: number) => {
    setExpandedOutputs(prev => ({ ...prev, [stepId]: !prev[stepId] }));
  }, []);

  const abortMission = useCallback(async () => {
    if (!call) return;
    try {
      await call('/api/v1/ai/stop', 'POST');
      setMessages(prev => [...prev, { role: 'ai', text: '⚠️ **Mission Aborted**: Tactical execution stopped by supervisor.' }]);
      setActiveMission(null);
    } catch (e) {
      console.error('Abort failed', e);
    }
  }, [call]);

  useEffect(() => {
    window.dispatchEvent(new CustomEvent('cyberai:chat_update', { detail: { messages } }));
  }, [messages]);

  const handleScroll = (e: React.UIEvent<HTMLDivElement>) => {
    const { scrollTop, scrollHeight, clientHeight } = e.target as HTMLDivElement;
    setIsAtBottom(scrollHeight - scrollTop - clientHeight < 50);
  };

  useEffect(() => {
    const handler = (e: Event) => {
      const ev = (e as CustomEvent).detail;
      if (ev.type === 'nexus_update') {
        const { event, data } = ev.data;
        let text = '';

        switch (event) {
          case 'status':
            text = `🔄 **System Status:** ${data.status.toUpperCase()}`;
            setActiveMission({ status: data.status, detail: 'Calculating next steps...' });
            break;
          case 'step_start':
            text = `⚙️ **Executing Task #${data.step_id}**\n\`\`\`bash\n${data.command}\n\`\`\``;
            setActiveMission({ status: 'executing', detail: `Step #${data.step_id}: ${data.command.split(' ')[0]}` });
            break;
          case 'step_end':
            const fullOutput = data.output || 'No output.';
            const snippet = fullOutput.slice(0, 500);
            const isTruncated = fullOutput.length > 500;
            text = `✅ **Task #${data.step_id} Complete (${data.status})**\n**Output:**\n\`\`\`text\n${snippet}${isTruncated ? '\n[... truncated]' : ''}\n\`\`\``;
            setMessages(prev => [...prev, { role: 'ai', text, _fullOutput: isTruncated ? fullOutput : null, _stepId: data.step_id }]);
            setActiveMission({ status: 'observing', detail: 'Analyzing artifacts...' });
            return;
          case 'findings':
            text = `💡 **New Intelligence Discovered:**\n${data.findings?.map((f: string) => `- ${f}`).join('\n')}`;
            break;
          case 'plan_updated':
            text = `📝 **Strategic Plan Adjusted.** Added ${data.new_steps?.length} new tasks to the mission queue.`;
            break;
          case 'mission_complete':
            const missionReport = data.state?.report || '';
            text = `🏁 **MISSION ACCOMPLISHED**\n\nFinal Status: **${data.state?.status?.toUpperCase() || 'COMPLETE'}**\nIterations: ${data.state?.iteration}\nTotal Findings: ${data.state?.evidence?.length || 0}`;
            if (missionReport) {
              text += `\n\n---\n\n${missionReport}`;
            }
            setActiveMission(null);
            break;
          case 'chat_message':
            if (data.text) {
              setMessages(prev => [...prev, { role: 'ai', text: data.text }]);
            }
            return;
          case 'step_output':
            return;
          default:
            return;
        }

        setMessages(prev => [...prev, { role: 'ai', text }]);
      }
    };
    window.addEventListener('cyberai:ws', handler);
    return () => window.removeEventListener('cyberai:ws', handler);
  }, []);

  useEffect(() => {
    if (isAtBottom) {
      endRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
  }, [messages, isAtBottom]);

  useEffect(() => {
    const handler = (e: Event) => {
      const msg = (e as CustomEvent).detail?.message;
      if (msg) sendMsg(msg);
    };
    window.addEventListener('cyberai:ask', handler);
    return () => window.removeEventListener('cyberai:ask', handler);
  }, []);

  const sendMsg = async (text?: string) => {
    const msg = text || input.trim();
    if (!msg || busy) return;
    setInput('');
    setMessages(prev => [...prev, { role: 'user', text: msg }]);
    setBusy(true);

    try {
      const urlMatch = msg.match(/https?:\/\/([^\/\s,;)]+)/);
      const extractedTarget = urlMatch ? urlMatch[1] : (config?.target || '127.0.0.1');
      const r = await call('/api/v1/ai/chat', 'POST', { message: msg, model, target: extractedTarget });

      if (r?.status === 'mission_started' || r?.status === 'conversation') {
        let finalMsg = r.response;
        if (r.thought) {
          finalMsg = `<|think|>${r.thought}</|think|>\n\n${r.response}`;
        }
        setMessages(prev => [...prev, { role: 'ai', text: finalMsg, status: r.status, model: r.model }]);
      } else if (r?.status === 'error') {
        setMessages(prev => [...prev, { role: 'ai', text: `⚠️ **Mission Denied**: ${r.response || r.error}` }]);
      }
    } catch (e) {
      setMessages(prev => [...prev, { role: 'ai', text: `❌ **Connection Integrity Compromised**: Failed to sync with AI Core.` }]);
    }

    setBusy(false);
  };

  return (
    <div className="h-full flex flex-col bg-deep/50 backdrop-blur-xl">
      {activeMission && (
        <MissionStatusBar mission={activeMission} onStop={abortMission} />
      )}

      <div onScroll={handleScroll} className="flex-1 overflow-y-auto p-4 space-y-6 custom-scrollbar">
        <AnimatePresence initial={false}>
          {messages.map((m: any, i: number) => {
            const hasFullOutput = m._fullOutput && m._stepId;
            const isExpanded = hasFullOutput && expandedOutputs[m._stepId!];
            return (
              <motion.div
                key={i}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.25, ease: 'easeOut' }}
                className={`flex flex-col ${m.role === 'user' ? 'items-end' : 'items-start'}`}
              >
                <div className="flex items-center gap-2 mb-1">
                  {m.role === 'ai' && <Brain className="w-3 h-3 text-purple-400" />}
                  <span className="text-[10px] font-bold text-text-dim uppercase tracking-widest">
                    {m.role === 'ai' ? 'Neural Link' : 'Admin'}
                  </span>
                </div>
                <div className={`max-w-[95%] p-5 rounded-2xl text-[15px] leading-relaxed ${
                  m.role === 'user'
                    ? 'bg-nexus-blue text-white shadow-lg shadow-nexus-blue/10'
                    : 'bg-panel/60 border border-slate-800/80 text-text-main shadow-xl hover:shadow-0'
                }`}
                style={m.role === 'ai' ? { boxShadow: '0 0 20px rgba(155,89,255,0.06), 0 4px 20px rgba(0,0,0,0.2)' } : {}}>
                  <div dangerouslySetInnerHTML={{ __html: sanitizeHtml(m.text) }} />
                  {hasFullOutput && (
                    <button
                      onClick={() => toggleOutput(m._stepId!)}
                      className="mt-2 flex items-center gap-1 text-[10px] font-bold text-nexus-blue hover:text-white transition-colors uppercase tracking-widest"
                    >
                      {isExpanded ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
                      {isExpanded ? 'Hide full output' : 'Show full output'}
                    </button>
                  )}
                  {isExpanded && hasFullOutput && (
                    <motion.div
                      initial={{ height: 0, opacity: 0 }}
                      animate={{ height: 'auto', opacity: 1 }}
                      transition={{ duration: 0.2 }}
                      className="mt-2 p-3 bg-black/40 rounded-xl border border-slate-800/60 max-h-96 overflow-y-auto"
                    >
                      <pre className="text-[11px] text-cyber-lime font-mono whitespace-pre-wrap break-all leading-relaxed">
                        {m._fullOutput}
                      </pre>
                    </motion.div>
                  )}
                </div>
              </motion.div>
            );
          })}
        </AnimatePresence>
        {busy && (
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            className="flex flex-col items-start"
          >
            <div className="flex items-center gap-2 mb-1 text-purple-400">
              <Zap className="w-3 h-3" />
              <span className="text-[10px] font-bold uppercase tracking-widest">Neural Processing</span>
            </div>
            <div className="flex items-center gap-1.5">
              <div className="w-2 h-2 bg-cyan-400 rounded-full animate-bounce [animation-delay:-0.3s]" />
              <div className="w-2 h-2 bg-purple-400 rounded-full animate-bounce [animation-delay:-0.15s]" />
              <div className="w-2 h-2 bg-green-400 rounded-full animate-bounce" />
            </div>
          </motion.div>
        )}
        <div ref={endRef} />
      </div>

      <QuickCommands onSend={sendMsg} />
      <ChatInput value={input} onChange={setInput} onSend={() => sendMsg()} busy={busy} />
    </div>
  );
};

export default React.memo(AIChat);
