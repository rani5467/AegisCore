import React, { Component, ErrorInfo, ReactNode } from 'react';
import { AlertTriangle, RefreshCw, Home } from 'lucide-react';

interface Props {
  children: ReactNode;
  fallbackTitle?: string;
  onReset?: () => void;
}

interface State {
  hasError: boolean;
  error: Error | null;
  errorInfo: ErrorInfo | null;
}

export default class ErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false,
    error: null,
    errorInfo: null,
  };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error, errorInfo: null };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error('[CyberAI ErrorBoundary]', error, errorInfo);
    this.setState({ errorInfo });

    // Handle stale Vite build chunks automatically
    const isChunkError =
      error.message?.includes('Failed to fetch dynamically imported module') ||
      error.message?.includes('error loading dynamically imported module');

    if (isChunkError) {
      const reloadedKey = 'cyberai_chunk_reloaded';
      const lastReload = sessionStorage.getItem(reloadedKey);
      const now = Date.now();
      if (!lastReload || now - Number(lastReload) > 10000) {
        sessionStorage.setItem(reloadedKey, String(now));
        window.location.reload();
      }
    }
  }

  private handleReset = () => {
    this.setState({ hasError: false, error: null, errorInfo: null });
    if (this.props.onReset) {
      this.props.onReset();
    }
  };

  private handleFullReload = () => {
    window.location.reload();
  };

  public render() {
    if (this.state.hasError) {
      const isChunkError =
        this.state.error?.message?.includes('Failed to fetch dynamically imported module') ||
        this.state.error?.message?.includes('error loading dynamically imported module');

      return (
        <div className="p-8 m-4 bg-red-950/40 border border-red-500/40 rounded-2xl text-slate-200 font-mono shadow-2xl backdrop-blur-md max-w-2xl mx-auto space-y-4 animate-in fade-in">
          <div className="flex items-center gap-3 text-red-400 font-bold text-sm uppercase tracking-wider">
            <AlertTriangle className="w-5 h-5 text-red-400 shrink-0" />
            <span>{this.props.fallbackTitle || 'Component Error Detected'}</span>
          </div>

          <p className="text-xs text-slate-300 font-sans leading-relaxed">
            {isChunkError
              ? 'A newer version of the application was deployed. A page refresh is needed to load the updated modules.'
              : 'An unexpected runtime error occurred while rendering this module. You can reload the component or refresh the page.'}
          </p>

          {this.state.error && (
            <div className="bg-black/60 p-3 rounded-xl border border-red-500/20 text-[11px] text-red-300 font-mono whitespace-pre-wrap break-all max-h-36 overflow-y-auto">
              {this.state.error.toString()}
            </div>
          )}

          <div className="flex gap-3 pt-2">
            <button
              onClick={this.handleReset}
              className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-white rounded-xl text-xs font-bold flex items-center gap-1.5 transition-all"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Retry Component
            </button>
            <button
              onClick={this.handleFullReload}
              className="px-4 py-2 bg-red-600 hover:bg-red-500 text-white rounded-xl text-xs font-bold flex items-center gap-1.5 transition-all shadow-lg shadow-red-900/40"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Reload Page
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
