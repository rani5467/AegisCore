import React, { useCallback, useEffect, useRef, useState } from 'react'
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  useNodesState,
  useEdgesState,
  Handle,
  Position,
  type NodeProps,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { Cpu, Target, AlertTriangle, Shield, Link2, Download } from 'lucide-react'
import { getGraphAttack, getGraphChains, getGraphSarif, getGraphTools } from '../services/api'
import { getApiErrorMessage } from '../utils/apiError'

const PHASE_COLORS: Record<string, string> = {
  recon: '#3b82f6',
  exploit: '#ef4444',
  'post-exploit': '#8b5cf6',
}

// ── Phase 6: deterministic attack-chain node rendering ──────────────────────
// Node types: SURFACE | CANDIDATE | FINDING | OBJECTIVE. Node status colors
// distinguish proposed / partially supported / ready / in progress /
// succeeded / refuted / abandoned / blocked.
const CHAIN_TYPE_COLORS: Record<string, string> = {
  SURFACE: '#3b82f6',
  CANDIDATE: '#f59e0b',
  FINDING: '#ef4444',
  OBJECTIVE: '#8b5cf6',
}

const CHAIN_STATUS_COLORS: Record<string, string> = {
  PROPOSED: '#64748b',
  PARTIALLY_SUPPORTED: '#f59e0b',
  READY: '#22c55e',
  IN_PROGRESS: '#3b82f6',
  SUCCEEDED: '#22c55e',
  REFUTED: '#ef4444',
  ABANDONED: '#64748b',
  BLOCKED: '#ef4444',
}

const CHAIN_STATUS_DOT: Record<string, string> = {
  PROPOSED: '●',
  PARTIALLY_SUPPORTED: '◐',
  READY: '●',
  IN_PROGRESS: '◉',
  SUCCEEDED: '✔',
  REFUTED: '✘',
  ABANDONED: '○',
  BLOCKED: '■',
}

const CHAIN_TYPE_ICON: Record<string, string> = {
  SURFACE: '🌐',
  CANDIDATE: '🎯',
  FINDING: '💥',
  OBJECTIVE: '🎯',
}

function ChainNodeView({ data }: { data: any }) {
  const typeColor = CHAIN_TYPE_COLORS[data?.type] || '#94a3b8'
  const statusColor = CHAIN_STATUS_COLORS[data?.status] || '#64748b'
  return (
    <div
      className="rounded-2xl border-2 px-4 py-3 shadow-lg min-w-[180px]"
      style={{
        borderColor: statusColor,
        background: 'rgba(15, 23, 42, 0.95)',
        backdropFilter: 'blur(12px)',
      }}
    >
      <Handle type="target" position={Position.Top} style={{ background: statusColor }} />
      <div className="flex items-center gap-2 mb-1">
        <span className="text-lg">{CHAIN_TYPE_ICON[data?.type] || '❓'}</span>
        <span className="text-[10px] font-black uppercase tracking-widest" style={{ color: typeColor }}>
          {data?.type}
        </span>
        <span className="text-[10px] ml-auto" style={{ color: statusColor }}>
          {CHAIN_STATUS_DOT[data?.status] || '●'} {data?.status}
        </span>
      </div>
      <div className="text-xs text-white font-medium leading-tight">{data?.label}</div>
      <div className="flex items-center gap-2 mt-2">
        <span className="text-[9px] uppercase tracking-wider text-slate-500">
          conf {data?.confidence}
        </span>
        {data?.value_class && (
          <span className="text-[9px] text-slate-500">{data?.value_class}</span>
        )}
      </div>
      <Handle type="source" position={Position.Bottom} style={{ background: statusColor }} />
    </div>
  )
}

function TechniqueNode({ data }: { data: any }) {
  return (
    <div
      className="rounded-2xl border-2 px-4 py-3 shadow-lg min-w-[180px]"
      style={{
        borderColor: data?.color || '#334155',
        background: 'rgba(15, 23, 42, 0.95)',
        backdropFilter: 'blur(12px)',
      }}
    >
      <Handle type="target" position={Position.Top} style={{ background: '#3b82f6' }} />
      <div className="flex items-center gap-2 mb-1">
        <span className="text-lg">{data?.icon || '❓'}</span>
        <span className="text-[10px] font-black uppercase tracking-widest" style={{ color: data?.color }}>
          {data?.id}
        </span>
      </div>
      <div className="text-xs text-white font-medium leading-tight">{data?.label}</div>
      <div className="flex items-center gap-2 mt-2">
        <span className="text-[9px] uppercase tracking-wider text-slate-500">{data?.tactic}</span>
        {data?.port && <span className="text-[9px] text-slate-500">:{data?.port}</span>}
      </div>
      <Handle type="source" position={Position.Bottom} style={{ background: '#3b82f6' }} />
    </div>
  )
}

const nodeTypes = { technique: TechniqueNode, chain: ChainNodeView }

interface GraphData {
  nodes: any[]
  edges: any[]
}

interface Props {
  call?: (endpoint: string, method?: string, body?: any) => Promise<any>
}

function layoutChainGraph(res: any) {
  const laidOut = res.graph.nodes.map((n: any, i: number) => ({
    ...n,
    position: { x: 250, y: i * 120 + 20 },
  }))
  const formattedNodes = laidOut.map((n: any) => ({ ...n, type: 'chain' }))
  const formattedEdges = (res.graph.edges || []).map((e: any, i: number) => ({
    ...e,
    id: e.id || `ce${i}`,
    label: e.type,
    style: { stroke: '#f59e0b', strokeWidth: 1.5 },
    labelStyle: { fill: '#94a3b8', fontSize: 9 },
  }))
  return { laidOut, formattedNodes, formattedEdges }
}

function layoutTechniqueGraph(res: any) {
  const laidOut = (res.graph.nodes || []).map((n: any, i: number) => ({
    ...n,
    position: { x: 250, y: i * 140 + 20 },
  }))
  return { laidOut, edges: res.graph.edges || [] }
}

export default function AttackGraph({ call }: Props) {
  const [graph, setGraph] = useState<GraphData | null>(null)
  const [stats, setStats] = useState<any>(null)
  const [chains, setChains] = useState<any[]>([])
  const [chainSummary, setChainSummary] = useState<any>(null)
  const [view, setView] = useState<'techniques' | 'chains'>('chains')
  const viewRef = useRef<'techniques' | 'chains'>('chains')
  viewRef.current = view
  const [loading, setLoading] = useState(true)
  const [sarifExporting, setSarifExporting] = useState(false)
  const [mcpToolCount, setMcpToolCount] = useState<number | null>(null)
  const [chainError, setChainError] = useState<string | null>(null)
  const [techniqueError, setTechniqueError] = useState<string | null>(null)

  const [nodes, setNodes, onNodesChange] = useNodesState<any>([])
  const [edges, setEdges, onEdgesChange] = useEdgesState<any>([])

  useEffect(() => {
    getGraphTools?.(call)
      .then((res) => {
        if (typeof res?.total === 'number') setMcpToolCount(res.total)
      })
      .catch(() => {})
  }, [call])

  const exportSarifFile = async () => {
    setSarifExporting(true)
    try {
      const sarif = await getGraphSarif(call)
      const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/sarif+json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `aegiscore-results-${new Date().toISOString().slice(0, 10)}.sarif`
      document.body.appendChild(a)
      a.click()
      document.body.removeChild(a)
      setTimeout(() => URL.revokeObjectURL(url), 10000)
    } catch (err) {
      setChainError(getApiErrorMessage(err, 'SARIF export failed'))
    } finally {
      setSarifExporting(false)
    }
  }

  useEffect(() => {
    let active = true
    setLoading(true)
    setChainError(null)
    setTechniqueError(null)

    // Phase 6: the same graph infra now also serves the deterministic
    // mission attack chains (same router /graph, same React Flow shape).
    getGraphChains(call)
      .then((res: any) => {
        if (!active) return
        if (res?.graph?.nodes?.length > 0) {
          const { laidOut, formattedNodes, formattedEdges } = layoutChainGraph(res)
          if (viewRef.current === 'chains') {
            setNodes(formattedNodes)
            setEdges(formattedEdges)
            setGraph({ nodes: laidOut, edges: res.graph.edges || [] })
          }
          setChains(res.chains || [])
          setChainSummary(res.summary)
        }
      })
      .catch((err) => {
        if (active) setChainError(getApiErrorMessage(err, 'Unable to load mission chains'))
      })
      .finally(() => {
        if (active) setLoading(false)
      })

    getGraphAttack(call)
      .then((res: any) => {
        if (!active || !res?.graph) return
        const { laidOut, edges: techEdges } = layoutTechniqueGraph(res)
        if (viewRef.current === 'techniques') {
          setNodes(laidOut)
          setEdges(techEdges)
          setGraph({ nodes: laidOut, edges: techEdges })
        }
        setStats({
          total_nodes: res.total_nodes,
          total_edges: res.total_edges,
          findings_count: res.findings_count,
          cvss: res.cvss_scores,
        })
      })
      .catch((err) => {
        if (active) setTechniqueError(getApiErrorMessage(err, 'Unable to load ATT&CK techniques'))
      })

    return () => {
      active = false
    }
  }, [call, setNodes, setEdges])

  const showChains = useCallback(() => {
    viewRef.current = 'chains'
    setView('chains')
    setChainError(null)
    getGraphChains(call)
      .then((res: any) => {
        if (viewRef.current !== 'chains') return
        if (res?.graph?.nodes?.length > 0) {
          const { laidOut, formattedNodes, formattedEdges } = layoutChainGraph(res)
          setNodes(formattedNodes)
          setEdges(formattedEdges)
          setGraph({ nodes: laidOut, edges: res.graph.edges || [] })
          setChains(res.chains || [])
          setChainSummary(res.summary)
        } else {
          setNodes([])
          setEdges([])
          setGraph(null)
          setChains(res?.chains || [])
          setChainSummary(res?.summary || null)
        }
      })
      .catch((err) => {
        if (viewRef.current === 'chains') {
          setChainError(getApiErrorMessage(err, 'Unable to load mission chains'))
        }
      })
  }, [call, setNodes, setEdges])

  const showTechniques = useCallback(() => {
    viewRef.current = 'techniques'
    setView('techniques')
    setTechniqueError(null)
    getGraphAttack(call)
      .then((res: any) => {
        if (viewRef.current !== 'techniques') return
        if (res?.graph) {
          const { laidOut, edges: techEdges } = layoutTechniqueGraph(res)
          setNodes(laidOut)
          setEdges(techEdges)
          setGraph({ nodes: laidOut, edges: techEdges })
          setStats({
            total_nodes: res.total_nodes,
            total_edges: res.total_edges,
            findings_count: res.findings_count,
            cvss: res.cvss_scores,
          })
        }
      })
      .catch((err) => {
        if (viewRef.current === 'techniques') {
          setTechniqueError(getApiErrorMessage(err, 'Unable to load ATT&CK techniques'))
        }
      })
  }, [call, setNodes, setEdges])

  return (
    <div className="h-full min-h-[600px] flex flex-col">
      {/* Header */}
      <div className="p-4 border-b border-slate-800/50 shrink-0">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-black uppercase tracking-widest flex items-center gap-2">
            <Target className="w-4 h-4 text-nexus-blue" /> Attack Graph
          </h2>
          <div className="flex items-center gap-2">
            {mcpToolCount !== null && (
              <span className="px-2 py-0.5 rounded bg-slate-800/80 border border-slate-700 text-[10px] font-mono text-slate-300">
                MCP Tools: {mcpToolCount}
              </span>
            )}
            <button
              type="button"
              onClick={() => void exportSarifFile()}
              disabled={sarifExporting}
              className="px-2.5 py-1 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 text-[10px] font-bold uppercase tracking-wider flex items-center gap-1 disabled:opacity-50"
            >
              <Download className="w-3 h-3" />
              {sarifExporting ? 'Exporting...' : 'Export SARIF'}
            </button>
          </div>
        </div>
        <div className="flex gap-2 mt-3">
          <button
            onClick={showChains}
            className={`px-3 py-1 rounded-lg text-[10px] font-bold uppercase tracking-wider border ${
              view === 'chains'
                ? 'bg-nexus-blue/20 border-nexus-blue text-nexus-blue'
                : 'border-slate-700 text-slate-400 hover:border-slate-500'
            }`}
          >
            Mission Chains
          </button>
          <button
            onClick={showTechniques}
            className={`px-3 py-1 rounded-lg text-[10px] font-bold uppercase tracking-wider border ${
              view === 'techniques'
                ? 'bg-nexus-blue/20 border-nexus-blue text-nexus-blue'
                : 'border-slate-700 text-slate-400 hover:border-slate-500'
            }`}
          >
            Techniques
          </button>
        </div>
        {view === 'chains' && chainError && (
          <p role="alert" className="mt-3 text-[10px] text-alert-red">Mission chains unavailable: {chainError}</p>
        )}
        {view === 'techniques' && techniqueError && (
          <p role="alert" className="mt-3 text-[10px] text-alert-red">ATT&amp;CK techniques unavailable: {techniqueError}</p>
        )}
      </div>

      {/* Stats bar */}
      {view === 'chains' && chainSummary ? (
        <div className="flex gap-4 px-4 py-2 border-b border-slate-800/30 shrink-0 bg-slate-900/50 flex-wrap">
          <div className="flex items-center gap-1 text-[10px] text-slate-400">
            <Link2 className="w-3 h-3 text-nexus-blue" />
            {chainSummary.chains_created} chains
          </div>
          <div className="flex items-center gap-1 text-[10px] text-slate-400">
            <Shield className="w-3 h-3 text-cyber-lime" />
            {chainSummary.chains_active} active
          </div>
          <div className="flex items-center gap-1 text-[10px] text-slate-400">
            <AlertTriangle className="w-3 h-3 text-alert-red" />
            {chainSummary.chains_blocked} blocked
          </div>
          <div className="flex items-center gap-1 text-[10px] text-slate-400">
            <Cpu className="w-3 h-3 text-cyber-lime" />
            {chainSummary.chains_succeeded} succeeded · {chainSummary.chains_refuted} refuted
          </div>
          <div className="flex items-center gap-1 text-[10px] text-slate-400">
            top score {chainSummary.top_chain_score}
          </div>
        </div>
      ) : stats ? (
        <div className="flex gap-4 px-4 py-2 border-b border-slate-800/30 shrink-0 bg-slate-900/50">
          <div className="flex items-center gap-1 text-[10px] text-slate-400">
            <Shield className="w-3 h-3 text-nexus-blue" />
            {stats.total_nodes} techniques
          </div>
          <div className="flex items-center gap-1 text-[10px] text-slate-400">
            <AlertTriangle className="w-3 h-3 text-alert-red" />
            {stats.findings_count} findings
          </div>
          {stats.cvss?.length > 0 && (
            <div className="flex items-center gap-1 text-[10px] text-slate-400">
              <Cpu className="w-3 h-3 text-cyber-lime" />
              Top CVSS: {Math.max(...stats.cvss.map((s: any) => s.cvss))}
            </div>
          )}
        </div>
      ) : null}

      {/* Chain list sidebar */}
      {view === 'chains' && chains.length > 0 && (
        <div className="shrink-0 border-b border-slate-800/30 bg-slate-900/40 px-4 py-2 max-h-28 overflow-y-auto">
          {chains.map((c: any) => (
            <div key={c.chain_id} className="flex items-center gap-2 text-[10px] py-0.5">
              <span className="text-nexus-blue font-bold">{c.chain_id}</span>
              <span
                className="font-bold uppercase tracking-wider"
                style={{ color: CHAIN_STATUS_COLORS[c.status] || '#94a3b8' }}
              >
                {c.status}
              </span>
              <span className="text-slate-400">
                score {c.score} · conf {c.confidence} · cost {c.estimated_cost}
              </span>
              {c.blockers?.length > 0 && (
                <span className="text-alert-red">blockers: {c.blockers.join('; ')}</span>
              )}
            </div>
          ))}
        </div>
      )}

      {/* React Flow canvas */}
      <div className="flex-1 min-h-[420px]">
        {loading ? (
          <div className="flex items-center justify-center h-full text-slate-500 text-xs">Loading attack graph...</div>
        ) : view === 'chains' && chainError ? (
          <div className="flex items-center justify-center h-full text-alert-red text-xs">Mission-chain data could not be loaded.</div>
        ) : view === 'techniques' && techniqueError && nodes.length === 0 ? (
          <div className="flex items-center justify-center h-full text-alert-red text-xs">ATT&amp;CK technique data could not be loaded.</div>
        ) : nodes.length === 0 ? (
          <div className="flex items-center justify-center h-full text-slate-500 text-xs">
            {view === 'techniques'
              ? 'No ATT&CK techniques detected yet — run a mission or scan to populate the graph'
              : 'No mission chains yet — run a mission to see the attack graph'}
          </div>
        ) : (
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            nodeTypes={nodeTypes}
            fitView
            attributionPosition="bottom-left"
          >
            <Background color="#1e293b" gap={20} />
            <Controls />
            <MiniMap
              style={{ background: '#0f172a' }}
              nodeColor={(n) =>
                (n.data as any)?.status
                  ? CHAIN_STATUS_COLORS[(n.data as any).status] || '#334155'
                  : (n.data as any)?.color || '#334155'
              }
              maskColor="rgba(2, 6, 23, 0.8)"
            />
          </ReactFlow>
        )}
      </div>
    </div>
  )
}
