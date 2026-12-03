const SIDEBAR_ITEMS = [
  { section: 'MISSION CONTROL' },
  { id: 'soc', icon: '🛡️', label: 'Command Center', pro: true },
  { id: 'dashboard', icon: '📊', label: 'Briefing' },
  { id: 'attackgraph', icon: '🔗', label: 'Attack Graph', pro: true },
  { id: 'siem', icon: '📡', label: 'Monitor Live' },
  { id: 'alerts', icon: '🚨', label: 'Tactical Alerts' },
  { id: 'network', icon: '🌐', label: 'Target Map' },
  { divider: true },
  { section: '🔴 OFFENSIVE OPS (PRO)' },
  { id: 'recon', icon: '🧠', label: 'AGENTIC MISSION', red: true, pro: true },
  { id: 'terminal', icon: '⚔️', label: 'Kali Console', red: true },
  { id: 'exploit', icon: '💥', label: 'Exploit DB', red: true },
  { id: 'payload', icon: '🎯', label: 'Exploit Forge', red: true },
  { id: 'web', icon: '🌐', label: 'Web Fuzzing', red: true },
  { id: 'ctf', icon: '🚩', label: 'CTF HUB', red: true, pro: true },
  { divider: true },
  { section: '🔵 DEFENSIVE OPS' },
  { id: 'defense', icon: '🛡️', label: 'Active Defense' },
  { id: 'threat', icon: '🕵️', label: 'Threat Intel' },
  { id: 'ir', icon: '⚡', label: 'Incident Response' },
  { id: 'rules', icon: '⚖️', label: 'Policy Engine' },
  { divider: true },
  { section: '🧠 AI ASSET' },
  { id: 'learning', icon: '📚', label: 'Mission Recap' },
  { id: 'report', icon: '📄', label: 'Final Report', action: 'report' },
];

const KALI_TOOLS = ['nmap', 'msf', 'nikto', 'sqlmap', 'ffuf', 'exploitdb', 'hashcat', 'john'];

interface SidebarProps {
  activeTab?: string;
  setTab?: (tab: string) => void;
  onReport?: () => void;
  backendOnline?: boolean;
  kaliTools?: Record<string, boolean>;
  stats?: any;
}

export default function Sidebar({ activeTab, setTab, onReport, backendOnline, kaliTools = {}, stats = {} }: SidebarProps) {
  const safeSetTab = setTab || (() => {});
  return (
    <nav className="sidebar">
      {SIDEBAR_ITEMS.map((item, idx) => {
        if (item.divider) return <div key={idx} className="ndiv" />;
        if (item.section) return <div key={idx} className="ns">{item.section}</div>;
        return (
          <div
            key={item.id}
            className={`ni ${activeTab === item.id ? 'on' : ''} ${item.red ? 'ri' : ''}`}
            data-pro={item.pro ? 'true' : 'false'}
            onClick={() => item.action === 'report' ? (onReport && onReport()) : safeSetTab(item.id || '')}
          >
            <span className="ic">{item.icon}</span>
            {item.label}
            {item.id === 'alerts' && stats?.alerts_count > 0 && (
              <span className="nbadge red">{stats.alerts_count}</span>
            )}
          </div>
        );
      })}

      <div className="kbox">
        <div className="kt">⚡ KALI TOOLS STATUS</div>
        <div className="kg">
          {KALI_TOOLS.map(t => (
            <div
              key={t}
              className={`ktool ${kaliTools[t] || kaliTools[t === 'msf' ? 'metasploit' : t] ? 'active' : ''}`}
              onClick={() => safeSetTab('terminal')}
            >{t}</div>
          ))}
        </div>
      </div>

      <div className="brain">
        <div className="brain-t">🧠 PRO ENGINE STATUS</div>
        <div className="bs"><span>Field Scans</span><span style={{ color: 'var(--purple)' }}>{stats.scan_count || 0}</span></div>
        <div className="bb"><div className="bf" style={{ width: `${Math.min(100, (stats.scan_count||0)*2)}%`, background: 'linear-gradient(90deg, var(--purple), var(--cyan))' }} /></div>
        <div className="brain-info">
          🟢 Local Engine: GEMMA 4 (Ollama)
        </div>
      </div>
    </nav>
  );
}
