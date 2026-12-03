import React, { useState, useEffect, useRef } from 'react'
import { Terminal, Key, ShieldCheck, XCircle, Server, Clock, Loader2 } from 'lucide-react'
import { getApiErrorMessage } from '../utils/apiError'
import { HITL_CREDENTIAL_TTL_SECONDS, getHitlTiming } from '../utils/nexusHelpers'

interface SSHRequest {
  id: string
  host: string
  port: number
  username: string
  reason?: string
  timestamp?: number
  receivedAtMs?: number
}

interface Props {
  open: boolean
  request: SSHRequest | null
  onSubmit: (id: string, password: string) => Promise<void> | void
  onCancel: () => void
}

export default function SSHPasswordModal({ open, request, onSubmit, onCancel }: Props) {
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [nowMs, setNowMs] = useState(() => Date.now())
  const submittingRef = useRef(false)

  useEffect(() => {
    submittingRef.current = false
    setPassword('')
    setBusy(false)
    setError(null)
    setNowMs(Date.now())
  }, [request?.id, open])

  useEffect(() => {
    if (!open || !request) return
    const t = window.setInterval(() => setNowMs(Date.now()), 1000)
    return () => window.clearInterval(t)
  }, [open, request])

  useEffect(() => {
    if (!open || !request) return
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !busy) {
        onCancel()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [open, request, busy, onCancel])

  if (!open || !request) return null

  const { remainingSeconds, isExpired } = getHitlTiming(request, nowMs, HITL_CREDENTIAL_TTL_SECONDS)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (submittingRef.current || busy || !password || isExpired) return
    submittingRef.current = true
    setBusy(true)
    setError(null)
    try {
      await onSubmit(request.id, password)
      setPassword('')
    } catch (err) {
      setError(getApiErrorMessage(err, 'Failed to submit SSH credentials'))
    } finally {
      submittingRef.current = false
      setBusy(false)
    }
  }

  return (
    <div data-modal-priority="850" className="fixed inset-0 z-[850] flex items-center justify-center p-4 bg-black/90 backdrop-blur-md animate-in fade-in duration-300">
      <div className="w-full max-w-md bg-slate-900 border border-amber-500/50 rounded-3xl shadow-[0_0_60px_rgba(245,158,11,0.2)] overflow-hidden animate-in zoom-in-95 duration-300">

        <div className="bg-gradient-to-r from-amber-500 to-orange-600 p-6 flex flex-col items-center text-center">
          <div className="w-16 h-16 bg-white/10 rounded-2xl flex items-center justify-center mb-4 backdrop-blur-md border border-white/20">
            <Server className="w-8 h-8 text-white animate-pulse" />
          </div>
          <h2 className="text-xl font-black text-white uppercase tracking-widest mb-1">SSH Access Required</h2>
          <p className="text-[10px] text-white/70 font-bold uppercase tracking-[0.2em]">Remote Authentication Protocol</p>
        </div>

        <form onSubmit={handleSubmit} className="p-8 space-y-6">
          <div className="bg-amber-500/5 border border-amber-500/20 rounded-2xl p-4 space-y-2">
            <div className="flex items-center gap-2 text-xs text-amber-400 font-mono">
              <Terminal className="w-3 h-3" />
              <span className="text-amber-300">ssh -p {request.port} {request.username}@{request.host}</span>
            </div>
            {request.reason && (
              <p className="text-[10px] text-slate-400">{request.reason}</p>
            )}
          </div>

          <div className="space-y-3">
            <label className="text-[10px] font-black text-slate-400 uppercase tracking-widest flex items-center gap-2">
              <Key className="w-3 h-3 text-amber-500" /> SSH Password
            </label>
            <div className="relative group">
              <input
                autoFocus
                type="password"
                value={password}
                disabled={busy || isExpired}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full bg-black/60 border border-slate-800 focus:border-amber-500 focus:ring-1 focus:ring-amber-500/20 text-white p-4 rounded-2xl outline-none transition-all font-mono text-center tracking-widest disabled:opacity-40 disabled:cursor-not-allowed"
              />
            </div>
            <p className="text-[9px] text-slate-600 text-center italic">
              Password will be cached for this mission only.
            </p>
          </div>

          {error && (
            <div className="p-3 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-xs font-mono">
              {error}
            </div>
          )}

          <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
            <span>Request: {request.id}</span>
            <span className={isExpired ? 'text-amber-300 flex items-center gap-1' : 'text-cyan-300 flex items-center gap-1'}>
              <Clock className="w-3 h-3" />
              {isExpired ? 'Expired (120s timeout)' : `${remainingSeconds}s remaining`}
            </span>
          </div>

          <div className="flex gap-4 pt-2">
            <button
              type="submit"
              disabled={!password || busy || isExpired}
              className="flex-1 bg-white hover:bg-amber-500 text-black hover:text-white font-black py-4 rounded-2xl transition-all active:scale-95 flex items-center justify-center gap-2 disabled:opacity-30 disabled:grayscale disabled:cursor-not-allowed"
            >
              {busy ? (
                <Loader2 className="w-5 h-5 animate-spin" />
              ) : (
                <ShieldCheck className="w-5 h-5" />
              )}
              {isExpired ? 'REQUEST EXPIRED' : busy ? 'AUTHENTICATING...' : 'CONNECT'}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                if (!busy) onCancel();
              }}
              className="px-4 text-slate-500 hover:text-alert-red transition-colors disabled:opacity-30 disabled:cursor-not-allowed"
            >
              <XCircle className="w-6 h-6" />
            </button>
          </div>
        </form>

        <div className="bg-black/40 p-4 border-t border-slate-800/50 flex justify-between items-center">
          <span className="text-[8px] font-black text-slate-700 uppercase tracking-[0.3em]">SSH BRIDGE</span>
          <div className="flex gap-1">
            <div className="w-1 h-1 rounded-full bg-amber-500 animate-ping" />
            <div className="w-1 h-1 rounded-full bg-amber-500/40" />
            <div className="w-1 h-1 rounded-full bg-amber-500/20" />
          </div>
        </div>
      </div>
    </div>
  )
}
