import React, { useState, useEffect } from 'react';
import { Shield, ShieldOff, RefreshCw, Trash2, Globe, AlertCircle } from 'lucide-react';
import { getApiErrorMessage } from '../utils/apiError';
import { getBlueBlacklist, unblockBlueIP } from '../services/api';

interface BlacklistTableProps {
  call?: (url: string, method?: string, body?: any) => Promise<any>;
}

export default function BlacklistTable({ call }: BlacklistTableProps) {
  const [blacklist, setBlacklist] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [unblockingIp, setUnblockingIp] = useState<string | null>(null);

  const fetchBlacklist = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await getBlueBlacklist(call);
      if (res?.blacklist) {
        setBlacklist(res.blacklist);
      }
    } catch (e: any) {
      console.error("Failed to fetch blacklist:", e);
      setError(getApiErrorMessage(e, 'Failed to fetch IP blacklist'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchBlacklist();
    const t = setInterval(fetchBlacklist, 30000);
    return () => clearInterval(t);
  }, []);

  const handleUnblock = async (ip: any) => {
    setUnblockingIp(String(ip));
    setError(null);
    try {
      await unblockBlueIP(String(ip), call);
      await fetchBlacklist();
    } catch (e: any) {
      setError(getApiErrorMessage(e, `Failed to unblock ${ip}`));
    } finally {
      setUnblockingIp(null);
    }
  };

  return (
    <div className="bg-panel/40 backdrop-blur-xl border border-slate-800/50 rounded-2xl overflow-hidden shadow-2xl">
      <div className="p-4 border-b border-slate-800/50 flex justify-between items-center bg-slate-900/50">
        <div className="flex items-center gap-3">
          <Shield className="w-4 h-4 text-alert-red animate-pulse" />
          <h3 className="text-xs font-black text-white uppercase tracking-widest">Active IP Blacklist</h3>
        </div>
        <button 
          onClick={fetchBlacklist}
          disabled={loading}
          className="p-1.5 hover:bg-white/5 rounded-lg transition-colors disabled:opacity-30"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-nexus-blue ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {error && (
        <div className="m-3 p-2.5 rounded-lg bg-alert-red/10 border border-alert-red/40 text-alert-red text-[11px] font-mono flex items-center gap-2">
          <AlertCircle className="w-3.5 h-3.5 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="overflow-x-auto">
        <table className="w-full text-left text-[10px] font-mono">
          <thead>
            <tr className="bg-black/40 text-slate-500 uppercase tracking-tighter">
              <th className="px-4 py-3 font-bold">#ID</th>
              <th className="px-4 py-3 font-bold">IP Address</th>
              <th className="px-4 py-3 font-bold">Action</th>
              <th className="px-4 py-3 font-bold text-right">Operations</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/30">
            {blacklist.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-slate-600 italic tracking-widest">
                  NO ACTIVE BLOCKS DETECTED IN IPTABLES
                </td>
              </tr>
            ) : (
              blacklist.map((b, i) => (
                <tr key={i} className="hover:bg-white/[0.02] transition-colors group">
                  <td className="px-4 py-3 text-slate-500">#{b.num}</td>
                  <td className="px-4 py-3 font-bold text-white flex items-center gap-2">
                    <Globe className="w-3 h-3 text-nexus-blue opacity-50" />
                    {b.ip}
                  </td>
                  <td className="px-4 py-3">
                    <span className="px-2 py-0.5 bg-alert-red/10 text-alert-red rounded-full border border-alert-red/20 text-[9px] font-black uppercase">
                      DROPPED
                    </span>
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button 
                      onClick={() => handleUnblock(b.ip)}
                      disabled={unblockingIp === String(b.ip)}
                      className="px-3 py-1 bg-white/5 hover:bg-alert-red/20 border border-white/10 hover:border-alert-red/40 rounded-lg text-slate-400 hover:text-white transition-all flex items-center gap-2 ml-auto disabled:opacity-40"
                    >
                      <ShieldOff className="w-3 h-3" />
                      {unblockingIp === String(b.ip) ? 'UNBLOCKING...' : 'UNBLOCK'}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      
      <div className="p-3 bg-black/20 border-t border-slate-800/30 flex items-center justify-between">
        <span className="text-[9px] text-slate-500 uppercase font-black tracking-widest">
          {blacklist.length} Total Restrictions Active
        </span>
        <div className="flex gap-1">
          <div className="w-1 h-1 rounded-full bg-alert-red animate-ping" />
          <div className="w-1 h-1 rounded-full bg-alert-red" />
        </div>
      </div>
    </div>
  );
}
