import React from 'react'

interface SkeletonProps {
  lines?: number
  width?: string
  height?: string
  className?: string
}

export default function SkeletonLoader({ lines = 3, width = '100%', height = '16px', className = '' }: SkeletonProps) {
  return (
    <div className={`relative overflow-hidden rounded-lg ${className}`} role="status" aria-label="Loading" style={{ height: `calc(${height} * ${lines} + ${(lines - 1) * 12}px)` }}>
      <div className="absolute inset-0 bg-slate-900/60" />
      <div className="animate-scan absolute left-0 right-0 h-[2px] bg-gradient-to-r from-transparent via-cyan-400/60 to-transparent pointer-events-none" />
      {Array.from({ length: lines }).map((_, i) => (
        <div
          key={i}
          className="bg-slate-800/40 rounded-lg"
          style={{
            width: i === lines - 1 ? '60%' : width,
            height,
            marginBottom: i < lines - 1 ? '12px' : 0,
          }}
        />
      ))}
    </div>
  )
}
