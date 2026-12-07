import React, { useState } from 'react';
import { Shield } from 'lucide-react';

interface LoginScreenProps {
  onLogin: (username: string, password: string) => Promise<boolean>;
  onSkip?: () => void;
  authExpired?: boolean;
}

export default function LoginScreen({ onLogin, onSkip, authExpired = false }: LoginScreenProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const ok = await onLogin(username.trim(), password);
      if (!ok) setError('Invalid credentials');
    } catch (err: any) {
      setError(err.message || 'Connection error');
    }
    setBusy(false);
  };

  return (
    <div className="fixed inset-0 z-[9999] bg-ink flex items-center justify-center overflow-hidden">
      <div className="hex-grid-overlay" />
      <div className="absolute inset-0 opacity-[0.04] pointer-events-none"
        style={{
          backgroundImage: 'radial-gradient(circle at 25% 50%, #00f0c8 0%, transparent 50%), radial-gradient(circle at 75% 50%, #9b59ff 0%, transparent 50%)',
        }}
      />
      <form onSubmit={handleSubmit} className="glass-strong rounded-3xl p-12 w-[400px] flex flex-col gap-6 relative z-10 animate-fade-slide">
        <div className="text-center mb-4">
          <div className="flex justify-center mb-4">
            <div className="w-16 h-16 rounded-2xl bg-gradient-to-br from-cyan-500 to-purple-600 flex items-center justify-center shadow-lg shadow-cyan-500/20">
              <Shield className="w-8 h-8 text-white" />
            </div>
          </div>
          <div className="text-3xl font-black tracking-tighter">
            <span className="text-nexus-blue">AEGIS</span><span className="text-cyber-lime">CORE</span>
          </div>
          <div className="text-[10px] text-text-dim tracking-[3px] mt-2 font-mono font-bold uppercase">Autonomous Security & Orchestration Platform</div>
        </div>

        {authExpired && !error && (
          <div className="text-amber-300 text-xs font-mono text-center bg-amber-500/10 border border-amber-500/30 rounded-lg p-3">
            Session expired. Please sign in again.
          </div>
        )}

        <input
          type="text"
          name="username"
          value={username}
          onChange={e => setUsername(e.target.value)}
          placeholder="Username"
          autoComplete="username"
          className="w-full bg-ink/60 border border-white/10 rounded-xl px-4 py-3.5 text-white text-sm font-mono placeholder-slate-500 focus:outline-none focus:border-cyan-400/50 focus:shadow-[0_0_15px_rgba(0,240,200,0.06)] transition-all"
        />
        <input
          type="password"
          value={password}
          onChange={e => setPassword(e.target.value)}
          placeholder="Password"
          autoComplete="current-password"
          className="w-full bg-ink/60 border border-white/10 rounded-xl px-4 py-3.5 text-white text-sm font-mono placeholder-slate-500 focus:outline-none focus:border-cyan-400/50 focus:shadow-[0_0_15px_rgba(0,240,200,0.06)] transition-all"
        />

        <button
          type="submit" disabled={busy}
          className="w-full py-3.5 px-6 bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 disabled:opacity-50 text-white text-sm font-black tracking-widest uppercase rounded-xl transition-all active:scale-[0.98] shadow-lg shadow-cyan-500/10"
        >
          {busy ? (
            <span className="flex items-center justify-center gap-2">
              <span className="w-2 h-2 bg-white rounded-full animate-bounce [animation-delay:-0.3s]" />
              <span className="w-2 h-2 bg-white rounded-full animate-bounce [animation-delay:-0.15s]" />
              <span className="w-2 h-2 bg-white rounded-full animate-bounce" />
              CONNECTING
            </span>
          ) : 'SIGN IN'}
        </button>

        {onSkip && (
          <button
            type="button"
            onClick={onSkip}
            className="w-full py-3 bg-transparent text-text-dim border border-white/10 rounded-xl text-xs font-mono hover:text-white hover:border-white/30 transition-all cursor-pointer"
          >
            Enter Isolated Demo Mode (Offline)
          </button>
        )}

        {error && (
          <div className="text-alert-red text-xs font-mono text-center bg-alert-red/10 border border-alert-red/20 rounded-lg p-3">
            {error}
          </div>
        )}
      </form>
    </div>
  );
}
