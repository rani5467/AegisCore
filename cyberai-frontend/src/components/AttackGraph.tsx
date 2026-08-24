import React, { useCallback, useEffect, useState } from 'react'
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
import { Cpu, Target, AlertTriangle, Shield, Link2 } from 'lucide-react'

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

function ChainNodeView({ data }: NodeProps) {
  const typeColor = CHAIN_TYPE_COLORS[data.type] || '#94a3b8'
  const statusColor = CHAIN_STATUS_COLORS[data.status] || '#64748b'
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
        <span className="text-lg">{CHAIN_TYPE_ICON[data.type] || '❓'}</span>
        <span className="text-[10px] font-black uppercase tracking-widest" style={{ color: typeColor }}>
          {data.type}
        </span>
        <span className="text-[10px] ml-auto" style={{ color: statusColor }}>
          {CHAIN_STATUS_DOT[data.status] || '●'} {data.status}
        </span>
      </div>
      <div className="text-xs text-white font-medium leading-tight">{data.label}</div>
      <div className="flex items-center gap-2 mt-2">
        <span className="text-[9px] uppercase tracking-wider text-slate-500">
          conf {data.confidence}
        </span>
        {data.value_class && (
          <span className="text-[9px] text-slate-500">{data.value_class}</span>
        )}
      </div>
      <Handle type="source" position={Position.Bottom} style={{ background: statusColor }} />
    </div>
  )
}

function TechniqueNode({ data }: NodeProps) {
  return (
    <div
      className="rounded-2xl border-2 px-4 py-3 shadow-lg min-w-[180px]"
      style={{
        borderColor: data.color || '#334155',
        background: 'rgba(15, 23, 42, 0.95)',
        backdropFilter: 'blur(12px)',
      }}
    >
      <Handle type="target" position={Position.Top} style={{ background: '#3b82f6' }} />
      <div className="flex items-center gap-2 mb-1">
        <span className="text-lg">{data.icon || '❓'}</span>
        <span className="text-[10px] font-black uppercase tracking-widest" style={{ color: data.color }}>
          {data.id}
        </span>
      </div>
      <div className="text-xs text-white font-medium leading-tight">{data.label}</div>
      <div className="flex items-center gap-2 mt-2">
        <span className="text-[9px] uppercase tracking-wider text-slate-500">{data.tactic}</span>
        {data.port && <span className="text-[9px] text-slate-500">:{data.port}</span>}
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
  call: (endpoint: string, method?: string, body?: any) => Promise<any>
}

export default function AttackGraph({ call }: Props) {
  const [graph, setGraph] = useState<GraphData | null>(null)
  const [stats, setStats] = useState<any>(null)
  const [chains, setChains] = useState<any[]>([])
  const [chainSummary, setChainSummary] = useState<any>(null)
  const [view, setView] = useState<'techniques' | 'chains'>('chains')
  const [loading, setLoading] = useState(true)

  const [nodes, setNodes, onNodesChange] = useNodesState([])
  const [edges, setEdges, onEdgesChange] = useEdgesState([])

  useEffect(() => {
    if (!call) return
    setLoading(true)
    // Phase 6: the same graph infra now also serves the deterministic
    // mission attack chains (same router /graph, same React Flow shape).
    call('/api/v1/graph/chains', 'GET')
      .then((res: any) => {
        if (res?.graph?.nodes?.length > 0) {
          const laidOut = res.graph.nodes.map((n: any, i: number) => ({
            ...n,
            position: { x: 250, y: i * 120 + 20 },
          }))
          setNodes(laidOut.map((n: any) => ({ ...n, type: 'chain' })))
          setEdges(
            (res.graph.edges || []).map((e: any, i: number) => ({
              ...e,
              id: e.id || `ce${i}`,
              label: e.type,
              style: { stroke: '#f59e0b', strokeWidth: 1.5 },
              labelStyle: { fill: '#94a3b8', fontSize: 9 },
            })),
          )
          setGraph({ nodes: laidOut, edges: res.graph.edges || [] })
          setChains(res.chains || [])
          setChainSummary(res.summary)
          setView('chains')
        }
      })
      .catch(() => {})
      .finally(() => setLoading(false))

    call('/api/v1/graph/attack', 'GET')
      .then((res: any) => {
        if (res?.graph) {
          const laidOut = res.graph.nodes.map((n: any, i: number) => ({
            ...n,
            position: { x: 250, y: i * 140 + 20 },
          }))
          if (view === 'techniques') {
            setNodes(laidOut)
            setEdges(res.graph.edges || [])
            setGraph(res.graph)
          }
          if (!stats) {
            setStats({
              total_nodes: res.total_nodes,
              total_edges: res.total_edges,
              findings_count: res.findings_count,
              cvss: res.cvss_scores,
            })
          }
        }
      })
      .catch(() => {})
  }, [call, setNodes, setEdges, view, stats])

  const showTechniques = useCallback(() => {
    setView('techniques')
    call('/api/v1/graph/attack', 'GET').then((res: any) => {
      if (res?.graph) {
        const laidOut = res.graph.nodes.map((n: any, i: number) => ({
          ...n,
          position: { x: 250, y: i * 140 + 20 },
        }))
        setNodes(laidOut)
        setEdges(res.graph.edges || [])
        setGraph(res.graph)
      }
    })
  }, [call, setNodes, setEdges])

  return (
    <div className="h-full flex flex-col">
      {/* Header */}
      <div className="p-4 border-b border-slate-800/50 shrink-0">
        <h2 className="text-sm font-black uppercase tracking-widest flex items-center gap-2">
          <Target className="w-4 h-4 text-nexus-blue" /> Attack Graph
        </h2>
        <div className="flex gap-2 mt-3">
          <button
            onClick={() => setView('chains')}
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
      <div className="flex-1">
        {loading ? (
          <div className="flex items-center justify-center h-full text-slate-500 text-xs">Loading attack graph...</div>
        ) : nodes.length === 0 ? (
          <div className="flex items-center justify-center h-full text-slate-500 text-xs">No mission chains yet — run a mission to see the attack graph</div>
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