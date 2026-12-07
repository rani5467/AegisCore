import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Search, ArrowRight, Command, PanelRight, Settings, X, Maximize2, PanelLeft } from 'lucide-react';
import { NAV_GROUPS, NAV_ITEMS, NavItemDef } from '../data/navigation';
import { hasAnyPermission } from '../utils/permissions';

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  effectivePermissions: readonly string[];
  failClosed: boolean;
  canConfigure: boolean;
  onNavigate: (tab: string) => void;
  onReport: () => void;
  onOpenSettings: () => void;
  onToggleDrawer: () => void;
  drawerOpen: boolean;
  agentFullscreen?: boolean;
  onToggleFullscreen?: () => void;
  sidebarCompact?: boolean;
  onToggleSidebarCompact?: () => void;
}

interface PaletteEntry {
  key: string;
  label: string;
  description: string;
  groupLabel: string;
  keywords: string;
  run: () => void;
}

export default function CommandPalette({
  open,
  onClose,
  effectivePermissions,
  failClosed,
  canConfigure,
  onNavigate,
  onReport,
  onOpenSettings,
  onToggleDrawer,
  drawerOpen,
  agentFullscreen = false,
  onToggleFullscreen,
  sidebarCompact = false,
  onToggleSidebarCompact,
}: CommandPaletteProps) {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const groupLabelById = useMemo(
    () => Object.fromEntries(NAV_GROUPS.map((g) => [g.id, g.label])),
    [],
  );

  const entries = useMemo<PaletteEntry[]>(() => {
    const isItemVisible = (item: NavItemDef): boolean => {
      if (item.allowWithoutContext) return true;
      if (failClosed) return false;
      if (!item.permissions || item.permissions.length === 0) return false;
      return hasAnyPermission(effectivePermissions, item.permissions);
    };

    const navEntries: PaletteEntry[] = NAV_ITEMS.filter(isItemVisible).map((item) => ({
      key: `nav-${item.id}`,
      label: item.label,
      description: item.description || 'Open module view',
      groupLabel: groupLabelById[item.group] || item.group,
      keywords: `${item.label} ${item.description || ''} ${item.id} ${(item.keywords || []).join(' ')}`.toLowerCase(),
      run: () => {
        if (item.action === 'report') onReport();
        else onNavigate(item.id);
        onClose();
      },
    }));

    const quickActions: PaletteEntry[] = [
      {
        key: 'act-toggle-drawer',
        label: drawerOpen ? 'Collapse Neural Brain Drawer' : 'Expand Neural Brain Drawer',
        description: 'Toggle the right-hand AegisCore AI assistant panel (Ctrl+\\)',
        groupLabel: 'Workspace Action',
        keywords: 'toggle ai assistant drawer neural brain collapse expand',
        run: () => {
          onToggleDrawer();
          onClose();
        },
      },
    ];
    if (onToggleFullscreen) {
      quickActions.push({
        key: 'act-toggle-fullscreen-ai',
        label: agentFullscreen ? 'Exit Full Screen AI Agent' : 'Open AI Agent in Full Screen',
        description: 'Expand or restore Neural Brain: AegisCore full-viewport workspace (Ctrl+Shift+F)',
        groupLabel: 'Workspace Action',
        keywords: 'fullscreen full screen zoom expand maximize neural brain agent ai nexus',
        run: () => {
          onToggleFullscreen();
          onClose();
        },
      });
    }
    if (onToggleSidebarCompact) {
      quickActions.push({
        key: 'act-toggle-sidebar',
        label: sidebarCompact ? 'Expand Left Navigation Sidebar' : 'Compact Left Navigation Sidebar',
        description: 'Switch sidebar between full labels and compact icon rail (Ctrl+B)',
        groupLabel: 'Workspace Action',
        keywords: 'sidebar collapse expand compact navigation rail workspace width',
        run: () => {
          onToggleSidebarCompact();
          onClose();
        },
      });
    }
    if (canConfigure) {
      quickActions.push({
        key: 'act-settings',
        label: 'Open System Settings & Target Scope',
        description: 'Configure providers, API vault secrets, and workspace target whitelist',
        groupLabel: 'Workspace Action',
        keywords: 'settings config modal vault whitelist scope keys',
        run: () => {
          onOpenSettings();
          onClose();
        },
      });
    }
    return [...navEntries, ...quickActions];
  }, [
    agentFullscreen,
    canConfigure,
    drawerOpen,
    effectivePermissions,
    failClosed,
    groupLabelById,
    onClose,
    onNavigate,
    onOpenSettings,
    onReport,
    onToggleDrawer,
    onToggleFullscreen,
    onToggleSidebarCompact,
    sidebarCompact,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return entries.slice(0, 14);
    const terms = q.split(/\s+/).filter(Boolean);
    return entries.filter((e) => terms.every((t) => e.keywords.includes(t) || e.groupLabel.toLowerCase().includes(t))).slice(0, 16);
  }, [entries, query]);

  useEffect(() => {
    setSelectedIndex((prev) => (filtered.length === 0 ? 0 : Math.min(prev, filtered.length - 1)));
  }, [filtered.length]);

  if (!open) return null;

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((i) => (filtered.length ? (i + 1) % filtered.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((i) => (filtered.length ? (i - 1 + filtered.length) % filtered.length : 0));
    } else if (e.key === 'Enter' && filtered[selectedIndex]) {
      e.preventDefault();
      filtered[selectedIndex].run();
    } else if (e.key === 'Escape') {
      e.preventDefault();
      onClose();
    }
  };

  return (
    <div
      className="fixed inset-0 z-[58] flex items-start justify-center pt-[12vh] px-4 bg-black/70 backdrop-blur-sm animate-in fade-in duration-150"
      role="dialog"
      aria-modal="true"
      aria-label="Command Palette"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl bg-deep border border-slate-700/80 rounded-2xl shadow-2xl overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 px-4 py-3.5 border-b border-slate-800 bg-ink/60">
          <Search className="w-4 h-4 text-cyan-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Jump to tool, SOC view, Ghidra, automation, or workspace action..."
            aria-label="Command palette search"
            className="flex-1 bg-transparent text-sm text-white placeholder-slate-400 outline-none font-sans"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close command palette"
            className="p-1 rounded-md text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="max-h-[54vh] overflow-y-auto custom-scrollbar divide-y divide-slate-800/40 p-2">
          {filtered.length === 0 ? (
            <div className="py-10 text-center text-xs font-mono text-slate-400">
              No matching authorized modules found for "{query}".
            </div>
          ) : (
            filtered.map((entry, idx) => {
              const active = idx === selectedIndex;
              return (
                <button
                  key={entry.key}
                  type="button"
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={entry.run}
                  className={`w-full flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl text-left transition-colors ${
                    active ? 'bg-nexus-blue/20 border border-nexus-blue/40 text-white' : 'border border-transparent text-slate-300 hover:bg-panel/60'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold truncate">{entry.label}</span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800/90 text-slate-300 border border-slate-700/70 shrink-0">
                        {entry.groupLabel}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 truncate mt-0.5">{entry.description}</p>
                  </div>
                  <ArrowRight className={`w-4 h-4 shrink-0 ${active ? 'text-cyan-300' : 'text-slate-600'}`} />
                </button>
              );
            })
          )}
        </div>

        <div className="px-4 py-2.5 border-t border-slate-800 bg-ink/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
          <div className="flex flex-wrap items-center gap-4">
            <span className="flex items-center gap-1"><Command className="w-3 h-3 text-cyan-400" /> ↑↓ Navigate</span>
            <span>↵ Open</span>
            <span>Esc Close</span>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <span className="flex items-center gap-1"><Maximize2 className="w-3 h-3" /> Ctrl+Shift+F Fullscreen</span>
            <span className="flex items-center gap-1"><PanelLeft className="w-3 h-3" /> Ctrl+B Rail</span>
            <span className="flex items-center gap-1"><PanelRight className="w-3 h-3" /> Ctrl+\ Drawer</span>
            {canConfigure && <span className="flex items-center gap-1"><Settings className="w-3 h-3" /> Settings</span>}
          </div>
        </div>
      </div>
    </div>
  );
}
