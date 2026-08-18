import React from 'react'
import { RefreshCw } from 'lucide-react'

interface RetryButtonProps {
  onRetry: () => void
  label?: string
}

export default function RetryButton({ onRetry, label = 'Retry' }: RetryButtonProps) {
  return (
    <button
      onClick={onRetry}
      className="flex items-center gap-2 text-xs font-bold text-nexus-blue hover:text-white transition-colors uppercase tracking-widest"
    >
      <RefreshCw className="w-3 h-3" />
      {label}
    </button>
  )
}
