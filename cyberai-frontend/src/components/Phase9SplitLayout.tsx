import React from 'react';
import { Terminal } from 'lucide-react';

interface Phase9SplitLayoutProps {
  children: React.ReactNode;
  output: string;
  emptyOutputText: string;
  outputLabel?: string;
  onClearOutput?: () => void;
}

/**
 * Shared responsive split layout for Phase 9 Advanced views.
 * Places configuration controls and output side-by-side when the center workspace
 * has >= ~560px (1280px/1440px viewports) and cleanly stacks them vertically on
 * narrower widths (e.g. 1024x768) so the Output pane never collapses below 280px.
 */
export default function Phase9SplitLayout({
  children,
  output,
  emptyOutputText,
  outputLabel = 'Output',
  onClearOutput,
}: Phase9SplitLayoutProps) {
  return (
    <div
      data-testid="phase9-split-layout"
      className="flex flex-wrap items-stretch gap-4 w-full min-w-0 min-h-full bg-deep text-white font-mono text-xs"
    >
      <div
        data-testid="phase9-config-panel"
        className="flex-[1_1_240px] min-w-[min(240px,100%)] 2xl:max-w-[360px] bg-ink/20 border border-slate-800/50 rounded-xl p-4 space-y-4 overflow-y-auto"
      >
        {children}
      </div>

      <div
        data-testid="phase9-output-panel"
        className="flex-[2_1_300px] min-w-[min(280px,100%)] bg-ink/20 border border-slate-800/50 rounded-xl p-4 flex flex-col overflow-y-auto"
      >
        <div className="flex items-center gap-2 mb-3 shrink-0">
          <Terminal className="w-4 h-4 text-slate-500 shrink-0" />
          <span className="text-[10px] text-slate-500 uppercase tracking-widest">
            {outputLabel}
          </span>
          {output && onClearOutput && (
            <button
              type="button"
              onClick={onClearOutput}
              className="ml-auto text-[10px] text-slate-600 hover:text-white transition"
            >
              Clear
            </button>
          )}
        </div>
        <pre className="w-full min-w-0 flex-1 min-h-[220px] max-h-[65vh] bg-ink border border-slate-800 rounded-lg p-4 text-[11px] text-slate-300 overflow-x-auto overflow-y-auto whitespace-pre-wrap break-words">
          {output || emptyOutputText}
        </pre>
      </div>
    </div>
  );
}
