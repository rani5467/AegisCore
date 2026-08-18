import React, { useState, useEffect } from 'react';
import { Zap, Power } from 'lucide-react';
import AIChat from './AIChat';
import ApprovalModal from './ApprovalModal';
import SudoPasswordModal from './SudoPasswordModal';
import LeftSidebar from './LeftSidebar';
import TopHudBar from './TopHudBar';
import DefaultSocContent from './DefaultSocContent';

export default function CommandCenter({
  stats, alerts, backendOnline, clock, user, activeTab, setTab, onReport, openModal, call, config,
  approvalRequest, onApprove, onReject,
  sudoRequest, onSudoSubmit, onSudoCancel,
  children
}) {
  const [missionActive, setMissionActive] = useState(false);
  const [missionBusy, setMissionBusy] = useState(false);
  const [discoveredAssets, setDiscoveredAssets] = useState([]);

  useEffect(() => {
    if (config?.hexstrikeMode) {
      document.body.className = `theme-${config.hexstrikeMode}`;
    }
  }, [config?.hexstrikeMode]);

  useEffect(() => {
    if (backendOnline) {
      call('/api/v1/blue/assets', 'GET').then(res => {
        if (res?.assets) setDiscoveredAssets(res.assets);
      }).catch(() => {});
      const checkMission = () => {
        call('/api/v1/ai/mission/status', 'GET').then(res => {
          if (res) setMissionActive(res.active);
        }).catch(() => {});
      };
      checkMission();
      const interval = setInterval(checkMission, 3000);
      return () => clearInterval(interval);
    }
  }, [backendOnline, call]);

  const handleSwitchModel = async (id: string) => {
    const modelMap: Record<string, string> = {
      gemini: 'gemini-3.1-pro-preview',
      deepseek: 'deepseek/deepseek-chat',
      claude: 'claude-sonnet-4-20250514',
      grok: 'grok-4.20-reasoning',
      cloud: 'openrouter/auto',
      local: 'ollama/gemma:2b',
    };
    const newCfg: Record<string, any> = { ...config, hexstrikeMode: id, geminiModel: modelMap[id] || config.geminiModel };
    if (id === 'grok') { newCfg.grokModel = modelMap.grok; }
    if (id === 'claude') { newCfg.geminiModel = modelMap.claude; }
    await call('/api/v1/config/update', 'POST', newCfg);
    localStorage.setItem('cyberai_cfg', JSON.stringify(newCfg));
    window.location.reload();
  };

  const handleEmergencyLockdown = async () => {
    if (!confirm("⚠️ ATTENTION: This will DROP ALL incoming network traffic via iptables. Only localhost and established connections will be allowed. Proceed?")) return;
    try {
      const res = await call('/api/v1/blue/emergency-lockdown', 'POST');
      alert(res?.message || 'Lockdown activated.');
    } catch (e: any) {
      alert('Lockdown failed: ' + (e.message || 'Backend error'));
    }
  };

  const stopMission = async () => {
    setMissionBusy(true);
    try {
      await call('/api/v1/ai/stop', 'POST');
      setMissionActive(false);
      window.dispatchEvent(new CustomEvent('cyberai:ws', {
        detail: { type: 'nexus_update', data: { event: 'status', data: { status: 'Mission Aborted by User' } } }
      }));
    } catch (e) {
      alert("Failed to stop mission.");
    }
    setMissionBusy(false);
  };

  const baselineRisk = [
    { t: '00', risk: 12 }, { t: '01', risk: 15 }, { t: '02', risk: 8 },
    { t: '03', risk: 22 }, { t: '04', risk: 18 }, { t: '05', risk: 14 },
    { t: '06', risk: 25 }, { t: '07', risk: 20 }, { t: '08', risk: 16 },
    { t: '09', risk: 30 }, { t: '10', risk: 24 }, { t: '11', risk: 19 },
  ];

  return (
    <div className="flex h-screen bg-ink text-text-main overflow-hidden font-sans">
      <div className="hex-grid-overlay" />
      <LeftSidebar
        config={config}
        activeTab={activeTab}
        stats={stats}
        onNavigate={setTab}
        onReport={onReport}
        riskChartData={baselineRisk}
      />

      <div className="flex-1 flex flex-col relative overflow-hidden bg-ink">
        <TopHudBar
          config={config}
          backendOnline={backendOnline}
          clock={clock}
          user={user}
          approvalRequest={approvalRequest}
          sudoRequest={sudoRequest}
          onOpenModal={openModal}
          onSwitchModel={handleSwitchModel}
          onToggleUnrestricted={async () => {
            const newVal = !config.hexstrikeUnrestricted;
            await call('/api/v1/config/update', 'POST', { hexstrikeUnrestricted: newVal });
            const newCfg = { ...config, hexstrikeUnrestricted: newVal };
            localStorage.setItem('cyberai_cfg', JSON.stringify(newCfg));
            window.location.reload();
          }}
        />

        <div className="flex-1 overflow-y-auto p-8 relative z-10 custom-scrollbar animate-fade-slide">
          {activeTab === 'soc' ? (
            <DefaultSocContent
              stats={stats}
              backendOnline={backendOnline}
              discoveredAssets={discoveredAssets}
              onSetTab={setTab}
              onEmergencyLockdown={handleEmergencyLockdown}
            />
          ) : children}
        </div>
      </div>

      <div className="w-[30%] glass border-l border-white/5 flex flex-col z-10 overflow-hidden shadow-2xl">
        <div className="p-4 border-b border-white/5 flex justify-between items-center shrink-0 bg-ink/20">
          <h3 className="font-bold flex items-center gap-2 text-xs uppercase tracking-wider text-transparent bg-clip-text bg-gradient-to-r from-cyan-400 to-purple-400">
            <Zap className="w-4 h-4 text-cyan-400 animate-neural-pulse" />
            Neural Brain: HexStrike
          </h3>
          <div className="flex items-center gap-2">
            {missionActive && (
              <button
                onClick={stopMission}
                disabled={missionBusy}
                className="px-2 py-1 bg-alert-red/20 hover:bg-alert-red/40 text-alert-red border border-alert-red/40 rounded text-[9px] font-black uppercase tracking-widest transition-all shadow-[0_0_10px_rgba(255,34,85,0.2)] disabled:opacity-50 flex items-center gap-1"
              >
                <Power className="w-3 h-3" />
                {missionBusy ? 'Stopping...' : 'Stop Mission'}
              </button>
            )}
            <span className={`text-[10px] px-2 py-0.5 rounded font-mono font-bold animate-heartbeat ${backendOnline ? 'bg-cyber-lime/10 text-cyber-lime border border-cyber-lime/30' : 'bg-alert-red/10 text-alert-red border border-alert-red/30'}`}>
              {backendOnline ? 'LIVE AGENT' : 'AGENT OFFLINE'}
            </span>
          </div>
        </div>
        <div className="flex-1 overflow-hidden">
          <AIChat call={call} model={config?.model} config={config} backendOnline={backendOnline} />
        </div>
      </div>

      <ApprovalModal
        open={!!approvalRequest}
        request={approvalRequest}
        onApprove={onApprove}
        onReject={onReject}
      />

      <SudoPasswordModal
        open={!!sudoRequest}
        request={sudoRequest}
        onSubmit={onSudoSubmit}
        onCancel={onSudoCancel}
      />
    </div>
  );
}
