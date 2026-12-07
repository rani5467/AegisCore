import React, { useEffect, useRef } from 'react';
import { Send } from 'lucide-react';

interface ChatInputProps {
  value: string;
  onChange: (val: string) => void;
  onSend: () => void;
  busy: boolean;
}

export default function ChatInput({ value, onChange, onSend, busy }: ChatInputProps) {
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${Math.min(Math.max(el.scrollHeight, 52), 160)}px`;
  }, [value]);

  return (
    <div className="p-4 shrink-0">
      <div className="relative group">
        <textarea
          ref={textareaRef}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              onSend();
            }
          }}
          placeholder="Command input..."
          rows={2}
          className="w-full bg-ink/80 border border-slate-800 text-white p-3.5 pr-12 rounded-2xl focus:border-nexus-blue focus:ring-1 focus:ring-nexus-blue/20 outline-none transition-all resize-none shadow-2xl placeholder:text-slate-600 text-sm leading-relaxed overflow-y-auto custom-scrollbar"
        />
        <button
          type="button"
          aria-label="Send message"
          className={`absolute bottom-3.5 right-3.5 p-2 rounded-lg transition-all ${
            value.trim() ? 'bg-nexus-blue text-white shadow-lg shadow-nexus-blue/20 rotate-0' : 'text-slate-700 rotate-45'
          }`}
          onClick={onSend}
          disabled={busy || !value.trim()}
        >
          <Send className="w-4 h-4" />
        </button>
      </div>
    </div>
  );
}
