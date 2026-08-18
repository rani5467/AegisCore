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
import { Cpu, Target, AlertTriangle, Shield } from 'lucide-react'

const PHASE_COLORS: Record<string, string> = {
  recon: '#3b82f6',
  exploit: '#ef4444',
  'post-exploit': '#8b5cf6',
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

const nodeTypes = { technique: TechniqueNode }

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
  const [loading, setLoading] = useState(true)

  const [nodes, setNodes, onNodesChange] = useNodesState([])
  const [edges, setEdges, onEdgesChange] = useEdgesState([])

  useEffect(() => {
    if (!call) return
    setLoading(true)
    call('/api/v1/graph/attack', 'GET')
      .then((res: any) => {
        if (res?.graph) {
          // Auto-layout nodes in a vertical chain
          const laidOut = res.graph.nodes.map((n: any, i: number) => ({
            ...n,
            position: { x: 250, y: i * 140 + 20 },
          }))
          setNodes(laidOut)
          setEdges(res.graph.edges || [])
          setGraph(res.graph)
          setStats({ total_nodes: res.total_nodes, total_edges: res.total_edges, findings_count: res.findings_count, cvss: res.cvss_scores })
        }
      })
      .catch(() => {})
      .finally(() => setLoading(false))
  }, [call, setNodes, setEdges])

  return (
    <div className="h-full flex flex-col">
      {/* Header */}
      <div className="p-4 border-b border-slate-800/50 shrink-0">
        <h2 className="text-sm font-black uppercase tracking-widest flex items-center gap-2">
          <Target className="w-4 h-4 text-nexus-blue" /> Attack Graph
        </h2>
      </div>

      {/* Stats bar */}
      {stats && (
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
      )}

      {/* React Flow canvas */}
      <div className="flex-1">
        {loading ? (
          <div className="flex items-center justify-center h-full text-slate-500 text-xs">Loading attack graph...</div>
        ) : nodes.length === 0 ? (
          <div className="flex items-center justify-center h-full text-slate-500 text-xs">Run a scan to see the attack graph</div>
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
              nodeColor={(n) => (n.data as any)?.color || '#334155'}
              maskColor="rgba(2, 6, 23, 0.8)"
            />
          </ReactFlow>
        )}
      </div>
    </div>
  )
}
