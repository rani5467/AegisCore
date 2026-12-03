import { Shield } from 'lucide-react';

interface HeaderProps {
  model?: string;
  setModel?: (m: string) => void;
  team?: string;
  setTeam?: (t: string) => void;
  clock?: string;
  openModal?: () => void;
  user?: any;
  backendOnline?: boolean;
}

export default function Header({ model, setModel, team, setTeam, clock, openModal, user, backendOnline }: HeaderProps) {
  const safeSetTeam = setTeam || (() => {});
  return (
    <header className="soc-header">
      <a className="logo" href="#">
        <div className="logo-mark">
          <svg viewBox="0 0 30 30" fill="none">
            <defs>
              <linearGradient id="logoGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#00f0c8" />
                <stop offset="100%" stopColor="#9b59ff" />
              </linearGradient>
              <filter id="logoGlow">
                <feDropShadow dx="0" dy="0" stdDeviation="3" floodColor="#00f0c8" floodOpacity="0.5" />
              </filter>
            </defs>
            <polygon points="15,2 28,25 2,25" stroke="url(#logoGrad)" strokeWidth="1.5" fill="none" filter="url(#logoGlow)">
              <animate attributeName="stroke-opacity" values="0.6;1;0.6" dur="3s" repeatCount="indefinite" />
            </polygon>
            <circle cx="15" cy="18" r="4" fill="#00f0c8" opacity=".8">
              <animate attributeName="r" values="4;4.5;4" dur="2s" repeatCount="indefinite" />
            </circle>
            <line x1="15" y1="6" x2="15" y2="14" stroke="#ff2255" strokeWidth="1.5">
              <animate attributeName="y1" values="6;7;6" dur="2s" repeatCount="indefinite" />
              <animate attributeName="y2" values="14;13;14" dur="2s" repeatCount="indefinite" />
            </line>
          </svg>
        </div>
        <div>
          <div className="logo-text"><span className="r">HEX</span><span className="b">STRIKE</span></div>
          <div className="logo-sub">TACTICAL INTELLIGENCE</div>
        </div>
      </a>

      <div className="h-pills">
        <div className="pill"><div className={`pdot ${backendOnline ? 'green' : 'red'}`} />{backendOnline ? 'BACKEND: LIVE' : 'BACKEND: OFF'}</div>
        <div className="pill" style={{ borderColor: 'var(--purple)' }}>
            <div className={`pdot ${backendOnline ? 'pro' : 'red'}`} />
            {backendOnline ? 'KALI MCP: BRIDGE ACTIVE' : 'KALI MCP: DISCONNECTED'}
        </div>
        {user && <div className="pill"><div className="pdot cyan" />{user.username}</div>}
      </div>

      <div className="h-models">
        <div className="mchip local_gemma on">
          🟢 GEMMA 4 PRO
        </div>
      </div>

      <div className="h-right">
        <div className="team-sw">
          <button className={`tsw red ${team === 'red' ? 'on' : ''}`} onClick={() => safeSetTeam('red')}>🔴 RED</button>
          <button className={`tsw blue ${team === 'blue' ? 'on' : ''}`} onClick={() => safeSetTeam('blue')}>🔵 BLUE</button>
        </div>
        <div className="hclock">{clock}</div>
        <button className="btn ghost" onClick={openModal}>⚙️ API</button>
      </div>
    </header>
  );
}
