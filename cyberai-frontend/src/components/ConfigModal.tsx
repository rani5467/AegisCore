import React, { useState, useEffect, useMemo, useCallback, useRef } from 'react';
import {
  Settings,
  Shield,
  Globe,
  Database,
  Zap,
  Cpu,
  RefreshCw,
  X,
  CheckCircle2,
  AlertCircle,
  Save,
  Search,
  Trash2,
  Key,
  Lock,
} from 'lucide-react';
import {
  updateBackendConfig,
  fetchModels,
  getCurrentConfig,
  getVaultStatus,
  setVaultCredential,
  deleteVaultCredential,
} from '../services/api';
import { useTenant } from '../context/TenantContext';
import { Permission, hasAnyPermission, hasPermission } from '../utils/permissions';
import { getApiErrorMessage } from '../utils/apiError';
import { sanitizeConfigForStorage } from '../hooks/useApi';
import ConfirmDialog from './ConfirmDialog';
import WorkspaceWhitelistPanel from './WorkspaceWhitelistPanel';

interface ConfigModalProps {
  open: boolean;
  onClose: () => void;
  config: any;
  setConfig: (cfg: any) => void;
  tryConnect: () => Promise<boolean>;
  backendOnline?: boolean;
}

type VaultProviderId = 'gemini' | 'deepseek' | 'claude' | 'grok' | 'openrouter' | 'virustotal';

interface VaultProviderMeta {
  provider: VaultProviderId;
  label: string;
  placeholder: string;
  modeId?: string;
  borderActiveClass: string;
  legacyPrefix: string;
}

const VAULT_PROVIDERS: VaultProviderMeta[] = [
  {
    provider: 'gemini',
    label: 'Gemini API Key',
    placeholder: 'AIzaSy...',
    modeId: 'gemini',
    borderActiveClass: 'border-nexus-blue/50 shadow-[0_0_12px_rgba(59,130,246,0.06)]',
    legacyPrefix: 'geminiKey',
  },
  {
    provider: 'deepseek',
    label: 'DeepSeek API Key',
    placeholder: 'sk-...',
    modeId: 'deepseek',
    borderActiveClass: 'border-cyber-lime/50 shadow-[0_0_12px_rgba(0,240,200,0.06)]',
    legacyPrefix: 'deepseekKey',
  },
  {
    provider: 'claude',
    label: 'Claude API Key',
    placeholder: 'sk-ant-...',
    modeId: 'claude',
    borderActiveClass: 'border-purple-400/50 shadow-[0_0_12px_rgba(168,85,247,0.06)]',
    legacyPrefix: 'claudeKey',
  },
  {
    provider: 'grok',
    label: 'xAI Grok API Key',
    placeholder: 'xai-...',
    modeId: 'grok',
    borderActiveClass: 'border-cyan-400/50 shadow-[0_0_12px_rgba(34,211,238,0.06)]',
    legacyPrefix: 'grokKey',
  },
  {
    provider: 'openrouter',
    label: 'OpenRouter Key (Universal Switchboard)',
    placeholder: 'sk-or-v1-...',
    modeId: 'cloud',
    borderActiveClass: 'border-purple-400/50 shadow-[0_0_12px_rgba(168,85,247,0.06)]',
    legacyPrefix: 'hexstrikeApiKey',
  },
  {
    provider: 'virustotal',
    label: 'VirusTotal Intelligence Key',
    placeholder: 'vt_api_key_...',
    borderActiveClass: 'border-cyber-lime/40',
    legacyPrefix: 'virustotalKey',
  },
];

const EMPTY_SECRET_INPUTS: Record<VaultProviderId, string> = {
  gemini: '',
  deepseek: '',
  claude: '',
  grok: '',
  openrouter: '',
  virustotal: '',
};

interface VaultProviderStatus {
  configured?: boolean;
  masked_preview?: string;
}

interface SecurityPostureState {
  loaded: boolean;
  error?: string | null;
  unrestrictedModeActive?: boolean;
  unrestrictedModeReason?: string;
  mcpEnabled?: boolean;
  toolSpecValidation?: string;
  hitlEnforcement?: string;
  deploymentMode?: string;
}

function formatReportedBoolOrText(val: unknown): string {
  if (typeof val === 'boolean') return val ? 'Enforced' : 'Disabled';
  if (typeof val === 'string' && val.trim()) return val.trim();
  return 'Not reported';
}

export default function ConfigModal({
  open,
  onClose,
  config,
  setConfig,
  tryConnect,
  backendOnline,
}: ConfigModalProps) {
  const { activeContext, effectivePermissions, tenantEpoch } = useTenant();
  const orgId = activeContext?.organization_id ?? null;
  const wsId = activeContext?.workspace_id ?? null;

  const canReadVault = hasPermission(effectivePermissions, Permission.VAULT_METADATA_READ);
  const canCreateVault = hasPermission(effectivePermissions, Permission.VAULT_SECRET_CREATE);
  const canDeleteVault = hasPermission(effectivePermissions, Permission.VAULT_SECRET_DELETE);
  const canUpdateConfig = hasPermission(effectivePermissions, Permission.ORG_UPDATE);
  const canAccessOrgSettings = hasAnyPermission(effectivePermissions, [
    Permission.ORG_UPDATE,
    Permission.VAULT_METADATA_READ,
    Permission.VAULT_SECRET_CREATE,
    Permission.VAULT_SECRET_DELETE,
  ]);
  const canAccessWorkspaceWhitelist =
    !!wsId &&
    hasAnyPermission(effectivePermissions, [
      Permission.WS_WHITELIST_READ,
      Permission.WS_WHITELIST_UPDATE,
    ]);

  const [activeSection, setActiveSection] = useState<'system' | 'whitelist'>(() =>
    canAccessOrgSettings || !canAccessWorkspaceWhitelist ? 'system' : 'whitelist'
  );

  const [local, setLocal] = useState<any>(() => sanitizeConfigForStorage(config || {}));
  const [initialNonSecret, setInitialNonSecret] = useState<any>({});
  const [secretInputs, setSecretInputs] = useState<Record<VaultProviderId, string>>(EMPTY_SECRET_INPUTS);
  const [vaultMap, setVaultMap] = useState<Record<string, VaultProviderStatus>>({});
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [vaultLoading, setVaultLoading] = useState(false);
  const [savingVaultProvider, setSavingVaultProvider] = useState<string | null>(null);

  const [posture, setPosture] = useState<SecurityPostureState>({ loaded: false });
  const [status, setStatus] = useState<{ type: 'success' | 'error' | 'info'; message: string } | null>(null);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [availableModels, setAvailableModels] = useState<Array<{ id: string; name: string; free: boolean }>>([]);
  const [modelSearch, setModelSearch] = useState('');
  const [loadingModels, setLoadingModels] = useState(false);

  const [revokeTarget, setRevokeTarget] = useState<{ provider: VaultProviderId; label: string } | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const savingRef = useRef(false);
  const testingRef = useRef(false);
  const revokingRef = useRef(false);
  const savingVaultProviderRef = useRef<string | null>(null);
  const lastEpochRef = useRef(tenantEpoch);

  useEffect(() => {
    if (!open) {
      savingRef.current = false;
      testingRef.current = false;
      revokingRef.current = false;
      savingVaultProviderRef.current = null;
      lastEpochRef.current = tenantEpoch;
      setActiveSection(canAccessOrgSettings || !canAccessWorkspaceWhitelist ? 'system' : 'whitelist');
      return;
    }
    if (lastEpochRef.current !== tenantEpoch) {
      lastEpochRef.current = tenantEpoch;
      setActiveSection(canAccessOrgSettings || !canAccessWorkspaceWhitelist ? 'system' : 'whitelist');
      return;
    }
    if (!canAccessOrgSettings && canAccessWorkspaceWhitelist) {
      setActiveSection('whitelist');
    } else if (canAccessOrgSettings && !canAccessWorkspaceWhitelist) {
      setActiveSection('system');
    }
  }, [open, tenantEpoch, canAccessOrgSettings, canAccessWorkspaceWhitelist]);

  const filteredModels = useMemo(() => {
    if (!modelSearch) return availableModels.slice(0, 100);
    const q = modelSearch.toLowerCase();
    return availableModels
      .filter((m) => m.id.toLowerCase().includes(q) || m.name.toLowerCase().includes(q))
      .slice(0, 100);
  }, [availableModels, modelSearch]);

  const handleClose = useCallback(() => {
    if (saving || revoking || testing) return;
    setSecretInputs(EMPTY_SECRET_INPUTS);
    setRevokeTarget(null);
    setRevokeError(null);
    setStatus(null);
    onClose();
  }, [saving, revoking, testing, onClose]);

  const refreshVault = useCallback(async () => {
    if (!canReadVault) {
      setVaultMap({});
      setVaultError(null);
      return;
    }
    if (!orgId) {
      setVaultMap({});
      setVaultError('Select an Organization context to inspect encrypted Vault credentials.');
      return;
    }
    setVaultLoading(true);
    setVaultError(null);
    try {
      const res = await getVaultStatus();
      if (res && typeof res.providers === 'object' && res.providers !== null) {
        setVaultMap(res.providers);
      } else {
        setVaultMap({});
      }
    } catch (err) {
      setVaultMap({});
      setVaultError(getApiErrorMessage(err, 'Unable to load Vault status'));
    } finally {
      setVaultLoading(false);
    }
  }, [canReadVault, orgId]);

  useEffect(() => {
    if (!open) {
      document.body.style.overflow = 'unset';
      setSecretInputs(EMPTY_SECRET_INPUTS);
      return;
    }

    let cancelled = false;
    document.body.style.overflow = 'hidden';
    const cleanInitial = sanitizeConfigForStorage(config || {});
    setLocal(cleanInitial);
    setInitialNonSecret(cleanInitial);
    setSecretInputs(EMPTY_SECRET_INPUTS);
    setStatus(null);
    setVaultError(null);

    if (!canAccessOrgSettings) {
      setLoadingModels(false);
      setAvailableModels([]);
      setPosture({ loaded: false });
      setVaultMap({});
      return () => {
        cancelled = true;
        document.body.style.overflow = 'unset';
      };
    }

    setLoadingModels(true);
    setPosture({ loaded: false });

    Promise.allSettled([fetchModels(), getCurrentConfig()]).then(([modelsRes, cfgRes]) => {
      if (cancelled) return;
      if (modelsRes.status === 'fulfilled' && Array.isArray(modelsRes.value)) {
        setAvailableModels(modelsRes.value);
      }

      if (cfgRes.status === 'fulfilled' && cfgRes.value && cfgRes.value.status === 'success') {
        const serverCfg = cfgRes.value;
        const mergedNonSecret = sanitizeConfigForStorage({
          ...cleanInitial,
          apiUrl: serverCfg.apiUrl || cleanInitial.apiUrl,
          hexstrikeMode: serverCfg.hexstrikeMode ?? cleanInitial.hexstrikeMode,
          hexstrikePrimaryModel: serverCfg.hexstrikePrimaryModel ?? cleanInitial.hexstrikePrimaryModel,
          geminiModel: serverCfg.geminiModel ?? cleanInitial.geminiModel,
          ollamaModel: serverCfg.ollamaModel ?? cleanInitial.ollamaModel,
          grokModel: serverCfg.grokModel ?? cleanInitial.grokModel,
          mcpEnabled: serverCfg.mcpEnabled ?? cleanInitial.mcpEnabled,
          redisHost: serverCfg.redisHost || cleanInitial.redisHost,
          redisPort: serverCfg.redisPort || cleanInitial.redisPort,
        });
        setLocal(mergedNonSecret);
        setInitialNonSecret(mergedNonSecret);

        const secPosture = serverCfg.securityPosture || {};
        setPosture({
          loaded: true,
          error: null,
          unrestrictedModeActive:
            typeof serverCfg.unrestrictedModeActive === 'boolean'
              ? serverCfg.unrestrictedModeActive
              : typeof serverCfg.hexstrikeUnrestricted === 'boolean'
              ? serverCfg.hexstrikeUnrestricted
              : undefined,
          unrestrictedModeReason:
            typeof serverCfg.unrestrictedModeReason === 'string'
              ? serverCfg.unrestrictedModeReason
              : undefined,
          mcpEnabled: typeof serverCfg.mcpEnabled === 'boolean' ? serverCfg.mcpEnabled : undefined,
          toolSpecValidation: formatReportedBoolOrText(secPosture.toolSpecValidation ?? serverCfg.toolSpecValidation),
          hitlEnforcement: formatReportedBoolOrText(secPosture.hitlEnforcement ?? serverCfg.hitlEnforcement),
          deploymentMode: formatReportedBoolOrText(secPosture.deploymentMode ?? serverCfg.deploymentMode),
        });

        if (!canReadVault) {
          setVaultMap({});
        }
      } else {
        const errReason =
          cfgRes.status === 'rejected'
            ? getApiErrorMessage(cfgRes.reason, 'Failed to read server posture')
            : 'Server configuration response unavailable';
        setPosture({ loaded: true, error: errReason });
      }
      setLoadingModels(false);
    });

    void refreshVault();

    return () => {
      cancelled = true;
      document.body.style.overflow = 'unset';
    };
  }, [open, config, canReadVault, canAccessOrgSettings, refreshVault]);

  const handleStoreSingleSecret = async (provider: VaultProviderId, label: string) => {
    if (savingVaultProviderRef.current || savingVaultProvider || saving) return;
    const rawSecret = (secretInputs[provider] || '').trim();
    if (!rawSecret) return;
    if (!orgId) {
      setStatus({ type: 'error', message: 'Tenant Context Required: select an Organization to store Vault credentials.' });
      return;
    }
    if (!canCreateVault) {
      setStatus({ type: 'error', message: 'Permission Denied: lacks vault:secret:create permission.' });
      return;
    }

    savingVaultProviderRef.current = provider;
    setSavingVaultProvider(provider);
    setStatus(null);
    try {
      const res = await setVaultCredential(provider, rawSecret);
      setSecretInputs((prev) => ({ ...prev, [provider]: '' }));
      setVaultMap((prev) => ({
        ...prev,
        [provider]: {
          configured: true,
          masked_preview: res?.masked_preview || 'configured',
        },
      }));
      if (canReadVault) {
        await refreshVault();
      }
      setStatus({ type: 'success', message: `${label} encrypted and stored in organization Vault.` });
    } catch (err) {
      setStatus({ type: 'error', message: getApiErrorMessage(err, `Failed to store ${label}`) });
    } finally {
      savingVaultProviderRef.current = null;
      setSavingVaultProvider(null);
    }
  };

  const save = async () => {
    if (savingRef.current || saving || testing) return;
    savingRef.current = true;
    const enteredSecrets = (Object.entries(secretInputs) as Array<[VaultProviderId, string]>)
      .map(([provider, value]) => [provider, value.trim()] as [VaultProviderId, string])
      .filter(([, value]) => value.length > 0);

    const nonSecretKeys = [
      'apiUrl',
      'redisHost',
      'redisPort',
      'hexstrikeMode',
      'hexstrikePrimaryModel',
      'geminiModel',
      'ollamaModel',
      'grokModel',
      'mcpEnabled',
      'model',
    ];
    const nonSecretChanged = nonSecretKeys.some((k) => local?.[k] !== initialNonSecret?.[k]);

    setSaving(true);
    setStatus(null);

    try {
      if (enteredSecrets.length > 0) {
        if (!orgId) {
          throw new Error('TENANT_SELECTION_REQUIRED: Select an Organization before storing Vault secrets.');
        }
        if (!canCreateVault) {
          throw new Error('PERMISSION_DENIED: User lacks permission vault:secret:create');
        }
        for (const [provider, secret] of enteredSecrets) {
          const res = await setVaultCredential(provider, secret);
          setVaultMap((prev) => ({
            ...prev,
            [provider]: {
              configured: true,
              masked_preview: res?.masked_preview || 'configured',
            },
          }));
        }
        setSecretInputs(EMPTY_SECRET_INPUTS);
        if (canReadVault) {
          await refreshVault();
        }
      }

      if (nonSecretChanged || enteredSecrets.length === 0) {
        await updateBackendConfig({
          geminiModel: local.geminiModel,
          redisHost: local.redisHost,
          redisPort: Number.isFinite(Number(local.redisPort)) ? Number(local.redisPort) : undefined,
          model: local.model,
          hexstrikeMode: local.hexstrikeMode,
          ollamaModel: local.ollamaModel,
          grokModel: local.grokModel,
          mcpEnabled: local.mcpEnabled,
          hexstrikePrimaryModel: local.hexstrikePrimaryModel,
        });
      }

      const persisted = sanitizeConfigForStorage({
        ...config,
        ...local,
        unrestrictedModeActive: posture.unrestrictedModeActive,
        unrestrictedModeReason: posture.unrestrictedModeReason,
      });
      setConfig(persisted);
      setInitialNonSecret(sanitizeConfigForStorage(local));
      setSecretInputs(EMPTY_SECRET_INPUTS);

      setStatus({
        type: 'success',
        message:
          enteredSecrets.length > 0 && !nonSecretChanged
            ? 'Vault credential(s) encrypted and saved for active organization.'
            : 'Configuration synchronized with backend core & Vault.',
      });
    } catch (err: any) {
      setStatus({
        type: 'error',
        message: getApiErrorMessage(err, 'Configuration sync failed'),
      });
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  };

  const confirmRevokeCredential = async () => {
    if (!revokeTarget || revokingRef.current || revoking) return;
    revokingRef.current = true;
    setRevoking(true);
    setRevokeError(null);
    try {
      await deleteVaultCredential(revokeTarget.provider);
      setVaultMap((prev) => ({
        ...prev,
        [revokeTarget.provider]: { configured: false, masked_preview: '' },
      }));
      setSecretInputs((prev) => ({ ...prev, [revokeTarget.provider]: '' }));
      setStatus({
        type: 'success',
        message: `Vault credential for ${revokeTarget.label} revoked.`,
      });
      setRevokeTarget(null);
      if (canReadVault) {
        await refreshVault();
      }
    } catch (err) {
      setRevokeError(getApiErrorMessage(err, `Failed to revoke ${revokeTarget.label}`));
    } finally {
      revokingRef.current = false;
      setRevoking(false);
    }
  };

  const test = async () => {
    if (testingRef.current || testing || saving) return;
    testingRef.current = true;
    setTesting(true);
    setStatus({ type: 'info', message: 'Validating system handshake...' });
    try {
      const ok = await tryConnect();
      setStatus(
        ok
          ? { type: 'success', message: `Connection Established: Backend is active on ${local.apiUrl}` }
          : { type: 'error', message: 'Handshake failed: backend health endpoint unreachable.' },
      );
    } catch (err) {
      setStatus({ type: 'error', message: getApiErrorMessage(err, 'Backend health check failed') });
    } finally {
      testingRef.current = false;
      setTesting(false);
    }
  };

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (revokeTarget) return;
        const elements = document.querySelectorAll<HTMLElement>('[data-modal-priority]');
        for (const el of Array.from(elements)) {
          if (el.style.display === 'none') continue;
          const prio = parseInt(el.getAttribute('data-modal-priority') || '0', 10);
          if (prio > 60) return;
        }
        handleClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, revokeTarget, handleClose]);

  if (!open) return null;

  const brandColors: Record<string, string> = {
    gemini: 'from-blue-500 to-purple-600',
    deepseek: 'from-cyan-400 to-teal-500',
    claude: 'from-purple-500 to-pink-500',
    grok: 'from-cyan-400 to-blue-500',
    cloud: 'from-purple-400 to-cyan-400',
    local: 'from-slate-500 to-slate-700',
  };

  const unrestrictedLabel =
    posture.unrestrictedModeActive === true
      ? 'ENABLED (UNRESTRICTED)'
      : posture.unrestrictedModeActive === false
      ? 'DISABLED (RESTRICTED)'
      : 'Unknown';

  return (
    <div
      data-modal-priority="60"
      className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-[#0a0e1a]/90 backdrop-blur-md transition-all animate-in fade-in duration-300"
      onClick={(e) => {
        if (e.target === e.currentTarget) handleClose();
      }}
    >
      <div
        className="w-full max-w-2xl glass-strong rounded-3xl overflow-hidden flex flex-col animate-in zoom-in-95 duration-300 relative"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Header */}
        <div className="p-6 border-b border-white/5 bg-ink/30 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-nexus-blue/10 rounded-lg border border-nexus-blue/30 shadow-[0_0_12px_rgba(59,130,246,0.1)]">
              <Settings className="w-5 h-5 text-nexus-blue" />
            </div>
            <div>
              <h2 className="text-sm font-black text-white uppercase tracking-widest leading-none">
                {activeSection === 'whitelist' && canAccessWorkspaceWhitelist
                  ? 'Workspace Target Scope'
                  : 'System Configuration'}
              </h2>
              <p className="text-[10px] text-text-dim mt-1 uppercase tracking-tighter">
                {activeSection === 'whitelist' && canAccessWorkspaceWhitelist
                  ? `Target Whitelist Governance · WS: ${wsId || 'None'}`
                  : `Strategic Mission Parameters · Org: ${orgId || 'None'}`}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleClose}
            disabled={saving || revoking || testing}
            aria-label="Close configuration modal"
            className="p-2 text-slate-500 hover:text-white transition-colors disabled:opacity-30 disabled:cursor-not-allowed"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {(canAccessOrgSettings || canAccessWorkspaceWhitelist) && (
          <div
            role="tablist"
            aria-label="Configuration sections"
            className="px-6 py-2.5 bg-ink/40 border-b border-white/5 flex flex-wrap items-center gap-2 shrink-0"
          >
            {canAccessOrgSettings && (
              <button
                type="button"
                role="tab"
                aria-selected={activeSection === 'system'}
                data-testid="config-tab-system"
                onClick={() => setActiveSection('system')}
                className={`px-3 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-wider transition-all cursor-pointer ${
                  activeSection === 'system'
                    ? 'bg-nexus-blue/20 text-nexus-blue border border-nexus-blue/40'
                    : 'text-slate-400 hover:text-white border border-transparent'
                }`}
              >
                System & Vault
              </button>
            )}
            {canAccessWorkspaceWhitelist && (
              <button
                type="button"
                role="tab"
                aria-selected={activeSection === 'whitelist'}
                data-testid="config-tab-whitelist"
                onClick={() => setActiveSection('whitelist')}
                className={`px-3 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-wider transition-all cursor-pointer ${
                  activeSection === 'whitelist'
                    ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-white border border-transparent'
                }`}
              >
                Workspace Scope
              </button>
            )}
          </div>
        )}

        {/* Modal Body */}
        <div className="p-6 sm:p-8 space-y-8 overflow-y-auto max-h-[70vh] custom-scrollbar flex-1">
          {activeSection === 'whitelist' && canAccessWorkspaceWhitelist ? (
            <WorkspaceWhitelistPanel compact />
          ) : !canAccessOrgSettings ? (
            <div
              data-testid="config-access-restricted"
              className="bg-amber-950/35 border border-amber-500/40 text-amber-100 p-5 rounded-2xl text-xs space-y-2"
            >
              <div className="font-black uppercase tracking-wider text-amber-300">
                Configuration Access Restricted
              </div>
              <p className="text-slate-300 leading-relaxed">
                Your current role does not hold organization configuration or active workspace whitelist permissions.
              </p>
            </div>
          ) : (
            <>
              {/* Section: Strategic Link */}
          <section className="space-y-4">
            <div className="flex items-center gap-2 mb-2">
              <Globe className="w-3.5 h-3.5 text-nexus-blue" />
              <h3 className="text-[10px] font-black text-slate-400 uppercase tracking-widest">
                Strategic Bridge (API)
              </h3>
            </div>
            <div>
              <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-2 px-1">
                Kali MCP Terminal Interface
              </label>
              <input
                className="w-full bg-ink/60 border border-white/10 text-white p-4 rounded-2xl focus:border-cyan-400/50 outline-none transition-all font-mono text-xs placeholder:text-slate-800 shadow-inner"
                value={local.apiUrl || ''}
                onChange={(e) => setLocal({ ...local, apiUrl: e.target.value })}
                placeholder="http://localhost:8005"
              />
            </div>
          </section>

          {/* Section: Tactical Sync */}
          <section className="space-y-4">
            <div className="flex items-center gap-2 mb-2">
              <Database className="w-3.5 h-3.5 text-cyber-lime" />
              <h3 className="text-[10px] font-black text-slate-400 uppercase tracking-widest">
                Tactical Sync Services
              </h3>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-1 px-1">
                  Redis Host
                </label>
                <input
                  className="w-full bg-ink/40 border border-white/10 text-white p-3 rounded-xl focus:border-cyan-400/50 outline-none text-xs font-mono"
                  value={local.redisHost || 'localhost'}
                  onChange={(e) => setLocal({ ...local, redisHost: e.target.value })}
                />
              </div>
              <div>
                <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-1 px-1">
                  Port
                </label>
                <input
                  className="w-full bg-ink/40 border border-white/10 text-white p-3 rounded-xl focus:border-cyan-400/50 outline-none text-xs font-mono"
                  value={local.redisPort || 6379}
                  type="number"
                  onChange={(e) =>
                    setLocal({ ...local, redisPort: Number.parseInt(e.target.value, 10) || 6379 })
                  }
                />
              </div>
            </div>
          </section>

          {/* Section: ExecGate & Security Posture (Read-Only, Server-Reported) */}
          <section
            aria-label="ExecGate Security Posture"
            className="bg-slate-900/50 border border-slate-700/60 p-5 rounded-2xl space-y-4"
          >
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-xl bg-nexus-blue/10 border border-nexus-blue/30 text-nexus-blue">
                  <Lock className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-[11px] font-black text-white uppercase tracking-widest">
                    ExecGate &amp; Security Posture (Read-Only)
                  </h3>
                  <p className="text-[9px] text-slate-400">
                    Server-enforced execution boundaries. Cannot be toggled from the browser.
                  </p>
                </div>
              </div>
              <span
                className={`text-[9px] font-mono font-black px-2.5 py-1 rounded border uppercase ${
                  posture.unrestrictedModeActive === true
                    ? 'bg-alert-red/20 text-alert-red border-alert-red/40'
                    : posture.unrestrictedModeActive === false
                    ? 'bg-cyber-lime/10 text-cyber-lime border-cyber-lime/30'
                    : 'bg-slate-800 text-slate-400 border-slate-700'
                }`}
              >
                {unrestrictedLabel}
              </span>
            </div>

            {posture.error && (
              <div className="p-3 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-[11px] font-mono">
                {posture.error}
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px] font-mono">
              <div className="p-3 rounded-xl bg-ink/50 border border-slate-800/70">
                <div className="text-[9px] text-slate-500 uppercase">Unrestricted Policy Reason</div>
                <div className="text-slate-200 mt-0.5 break-all">
                  {posture.unrestrictedModeReason || 'Not reported'}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-ink/50 border border-slate-800/70">
                <div className="text-[9px] text-slate-500 uppercase">MCP Bridge</div>
                <div className="text-slate-200 mt-0.5">
                  {typeof posture.mcpEnabled === 'boolean'
                    ? posture.mcpEnabled
                      ? 'Enabled'
                      : 'Disabled'
                    : 'Not reported'}
                </div>
              </div>
              <div className="p-3 rounded-xl bg-ink/50 border border-slate-800/70">
                <div className="text-[9px] text-slate-500 uppercase">ToolSpec Validation</div>
                <div className="text-slate-200 mt-0.5">{posture.toolSpecValidation || 'Not reported'}</div>
              </div>
              <div className="p-3 rounded-xl bg-ink/50 border border-slate-800/70">
                <div className="text-[9px] text-slate-500 uppercase">HITL / Deployment Mode</div>
                <div className="text-slate-200 mt-0.5">
                  HITL: {posture.hitlEnforcement || 'Not reported'} · Env:{' '}
                  {posture.deploymentMode || 'Not reported'}
                </div>
              </div>
            </div>
          </section>

          {/* Section: AegisCore Intelligence & Tenant Vault */}
          <section className="bg-purple-900/10 border border-purple-500/20 p-5 rounded-2xl shadow-[0_0_30px_rgba(168,85,247,0.04)]">
            <div className="flex justify-between items-center mb-3">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 bg-purple-500/10 rounded-xl flex items-center justify-center border border-purple-500/30">
                  <Zap className="w-5 h-5 text-purple-400" />
                </div>
                <div>
                  <h3 className="text-[11px] font-black text-white uppercase tracking-widest">
                    AegisCore Dual-Mode Core
                  </h3>
                  <p className="text-[9px] text-purple-400 font-bold uppercase tracking-tight">
                    Cloud (OpenRouter) ➔ Local (Ollama) Fallback
                  </p>
                </div>
              </div>
              <div className="text-xs font-black text-cyber-lime bg-cyber-lime/10 px-3 py-1 rounded-full border border-cyber-lime/30 uppercase tracking-widest">
                AEGISCORE: ACTIVE
              </div>
            </div>

            <div className="text-[10px] text-text-dim border-t border-purple-500/20 pt-3 flex items-center gap-2">
              <Shield className="w-3 h-3 text-orange-400" />
              <span>
                <b>Memory Guard:</b> Local fallback is restricted to Quantized 4-bit models for 8GB RAM stability.
              </span>
            </div>

            <div className="mt-4 pt-4 border-t border-purple-500/20 space-y-6">
              <div>
                <label className="text-[10px] font-black text-purple-400 uppercase tracking-widest block mb-3 px-1">
                  Primary Intelligence Engine
                </label>
                <div className="grid grid-cols-2 gap-2 bg-ink/60 p-1.5 rounded-xl border border-purple-500/30">
                  {[
                    { id: 'cloud', label: 'OpenRouter (Best Free)', icon: <Globe className="w-3 h-3" /> },
                    { id: 'gemini', label: 'Google Gemini', icon: <Cpu className="w-3 h-3" /> },
                    { id: 'deepseek', label: 'DeepSeek V3', icon: <Zap className="w-3 h-3" /> },
                    { id: 'claude', label: 'Anthropic Claude', icon: <Cpu className="w-3 h-3" /> },
                    { id: 'grok', label: 'xAI Grok', icon: <Zap className="w-3 h-3" /> },
                    { id: 'local', label: 'Local Ollama', icon: <Shield className="w-3 h-3" /> },
                  ].map((mode) => (
                    <button
                      type="button"
                      key={mode.id}
                      className={`flex items-center justify-center gap-2 py-2.5 rounded-lg text-[10px] font-black tracking-widest uppercase transition-all ${
                        local.hexstrikeMode === mode.id
                          ? `bg-gradient-to-r ${brandColors[mode.id]} text-white shadow-lg shadow-purple-500/10 border border-white/10`
                          : 'text-slate-500 hover:text-purple-300 hover:bg-white/5 border border-transparent'
                      }`}
                      onClick={() => {
                        const updates: any = { hexstrikeMode: mode.id };
                        if (mode.id === 'cloud') {
                          if (!local.hexstrikePrimaryModel || !local.hexstrikePrimaryModel.startsWith('openrouter/')) {
                            updates.hexstrikePrimaryModel = 'openrouter/nvidia/nemotron-3.5-lightning:free';
                          }
                        } else if (mode.id === 'gemini') {
                          updates.hexstrikePrimaryModel = 'gemini/gemini-3.8-flash';
                          updates.geminiModel = 'gemini-3.8-flash';
                        } else if (mode.id === 'deepseek') {
                          updates.hexstrikePrimaryModel = 'deepseek/deepseek-chat';
                        }
                        setLocal({ ...local, ...updates });
                      }}
                    >
                      {mode.icon}
                      {mode.label}
                    </button>
                  ))}
                </div>
              </div>

              {/* Model Picker */}
              <div>
                <label className="text-[9px] font-bold text-text-dim uppercase tracking-widest block mb-2 px-1">
                  Active Reasoning Model
                </label>
                {loadingModels ? (
                  <div className="w-full bg-ink/60 border border-white/10 text-slate-500 p-3 rounded-xl text-xs font-mono animate-pulse">
                    Loading models from OpenRouter...
                  </div>
                ) : (
                  <>
                    {local.hexstrikeMode === 'cloud' && availableModels.length > 0 && (
                      <div className="relative mb-2">
                        <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-slate-500" />
                        <input
                          className="w-full bg-ink/60 border border-white/10 text-white pl-8 pr-3 py-2 rounded-xl focus:border-cyan-400/50 outline-none transition-all font-mono text-xs"
                          value={modelSearch}
                          onChange={(e) => setModelSearch(e.target.value)}
                          placeholder="Search models..."
                        />
                      </div>
                    )}
                    <select
                      className="w-full bg-ink/60 border border-white/10 text-white p-3 rounded-xl focus:border-cyan-400/50 outline-none transition-all font-mono text-xs shadow-inner cursor-pointer"
                      value={local.hexstrikePrimaryModel || local.geminiModel || ''}
                      onChange={(e) => {
                        const val = e.target.value;
                        setLocal({ ...local, hexstrikePrimaryModel: val, geminiModel: val });
                      }}
                    >
                      {local.hexstrikeMode === 'cloud' ? (
                        <>
                          <option disabled>⭐ RECOMMENDED FREE BENCHMARK MODELS ⭐</option>
                          <option value="openrouter/nvidia/nemotron-3.5-lightning:free">
                            ⚡ Nvidia Nemotron 3.5 Lightning (1M Context, Free, Fast)
                          </option>
                          <option value="openrouter/google/gemma-4-31b-it:free">
                            🧠 Google Gemma 4 31B Instruct (Free, High Reasoning)
                          </option>
                          <option value="openrouter/google/gemma-4-26b-a4b-it:free">
                            🧠 Google Gemma 4 26B (Free, Fast)
                          </option>
                          <option value="openrouter/liquid/lfm-2.5-2.6b:free">
                            ⚡ Liquid LFM 2.6B (Free, Lightweight)
                          </option>
                          <option value="openrouter/cohere/north-mini-code:free">
                            💻 Cohere North Mini Code (Free, Code Specialist)
                          </option>
                          <option value="openrouter/auto">🔄 Smart Router (Auto-select Best Available)</option>
                          {availableModels.length > 0 && (
                            <>
                              <option disabled>────────── ALL FREE MODELS ──────────</option>
                              {filteredModels
                                .filter(
                                  (m) =>
                                    m.free &&
                                    ![
                                      'nvidia/nemotron-3.5-lightning:free',
                                      'google/gemma-4-31b-it:free',
                                      'liquid/lfm-2.5-2.6b:free',
                                      'cohere/north-mini-code:free',
                                    ].includes(m.id.replace('openrouter/', '')),
                                )
                                .map((m) => (
                                  <option key={m.id} value={m.id}>
                                    {m.name || m.id}
                                  </option>
                                ))}
                              <option disabled>────────── ALL PAID MODELS ──────────</option>
                              {filteredModels
                                .filter((m) => !m.free)
                                .map((m) => (
                                  <option key={m.id} value={m.id}>
                                    {m.name || m.id}
                                  </option>
                                ))}
                            </>
                          )}
                          <option disabled>────────── ──────────</option>
                          <option value="__custom__">✏️ Custom Model ID</option>
                        </>
                      ) : (
                        <>
                          {local.hexstrikeMode === 'gemini' && (
                            <>
                              <option value="gemini/gemini-3.8-flash">Gemini 3.8 Flash (Active &amp; Fastest)</option>
                              <option value="gemini/gemini-3.1-pro-preview">Gemini 3.1 Pro (Flagship)</option>
                              <option value="gemini/gemini-3.1-flash-lite-preview">Gemini 3.1 Flash Lite</option>
                              <option value="gemini/gemini-3-pro-preview">Gemini 3.0 Pro (Stable)</option>
                              <option value="gemini/gemini-1.5-flash-latest">Gemini 1.5 Flash (Compatibility)</option>
                            </>
                          )}
                          {local.hexstrikeMode === 'deepseek' && (
                            <option value="deepseek/deepseek-chat">DeepSeek V3 (Elite Reasoning)</option>
                          )}
                          {local.hexstrikeMode === 'claude' && (
                            <>
                              <option value="anthropic/claude-sonnet-4-20250514">Claude Sonnet 4 (Latest)</option>
                              <option value="anthropic/claude-3-5-sonnet-20241022">Claude 3.5 Sonnet (Stable)</option>
                              <option value="anthropic/claude-3-haiku-20240307">Claude 3 Haiku (Fast)</option>
                              <option value="anthropic/claude-3-opus-20240229">Claude 3 Opus (Powerful)</option>
                            </>
                          )}
                          {local.hexstrikeMode === 'grok' && (
                            <option value="xai/grok-2-1212">Grok 2 (Stable)</option>
                          )}
                          {local.hexstrikeMode === 'local' && (
                            <>
                              <option value="ollama/gemma:2b">Gemma 2:2B (Balanced)</option>
                              <option value="ollama/llama3.1:8b">Llama 3.1:8B (Heavy)</option>
                              <option value="ollama/phi3:latest">Phi-3 Mini (Fast)</option>
                            </>
                          )}
                          <option value="__custom__">✏️ Custom Model ID</option>
                        </>
                      )}
                    </select>
                    {(local.hexstrikePrimaryModel === '__custom__' ||
                      (local.hexstrikeMode === 'cloud' &&
                        !local.hexstrikePrimaryModel?.startsWith('openrouter/') &&
                        !availableModels.find((m) => m.id === local.hexstrikePrimaryModel))) && (
                      <div className="mt-3">
                        <label className="text-[9px] font-bold text-nexus-blue uppercase tracking-widest block mb-2 px-1">
                          Custom Model ID
                        </label>
                        <input
                          className="w-full bg-ink/60 border border-nexus-blue/50 text-white p-3 rounded-xl focus:border-cyan-400/50 outline-none transition-all font-mono text-xs"
                          value={local.hexstrikePrimaryModel === '__custom__' ? '' : local.hexstrikePrimaryModel || ''}
                          onChange={(e) =>
                            setLocal({
                              ...local,
                              hexstrikePrimaryModel: e.target.value,
                              geminiModel: e.target.value,
                            })
                          }
                          placeholder="e.g. openrouter/openai/gpt-oss-120b:free"
                        />
                      </div>
                    )}
                  </>
                )}
                <p className="text-[8px] text-text-dim mt-2 px-1">
                  Current model: <b>{local.hexstrikePrimaryModel || local.geminiModel || 'not set'}</b>
                </p>
              </div>

              {/* Tenant-Scoped Encrypted Provider Credential Vault */}
              <div className="space-y-4 pt-4 border-t border-purple-500/10">
                <div className="flex items-center justify-between px-1">
                  <div className="flex items-center gap-1.5 text-[9px] font-bold text-nexus-blue uppercase tracking-widest">
                    <Key className="w-3 h-3" />
                    <span>Encrypted Provider Credential Vault</span>
                  </div>
                  <span className="text-[8px] text-slate-500 uppercase tracking-tighter">
                    AES-256-GCM Zero Client Persistence
                  </span>
                </div>

                {!canReadVault && (
                  <div className="p-3 rounded-xl bg-slate-900/70 border border-slate-700/60 text-slate-300 text-[11px] font-mono">
                    Vault credential metadata hidden (requires permission <span className="text-white">vault:metadata:read</span>).
                  </div>
                )}

                {canReadVault && vaultError && (
                  <div className="p-3 rounded-xl bg-alert-red/10 border border-alert-red/40 text-alert-red text-[11px] font-mono flex items-center justify-between gap-2">
                    <span>{vaultError}</span>
                    <button type="button" onClick={() => void refreshVault()} className="underline text-[10px]">
                      Retry
                    </button>
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  {VAULT_PROVIDERS.map((meta) => {
                    const entry = vaultMap[meta.provider];
                    const isConfigured = Boolean(entry?.configured);
                    const maskedPreview = entry?.masked_preview || '';
                    const typedValue = secretInputs[meta.provider] || '';
                    const inputDisabled = !canCreateVault || !orgId || saving || savingVaultProvider === meta.provider;

                    return (
                      <div key={meta.provider} className={meta.provider === 'openrouter' || meta.provider === 'virustotal' ? 'md:col-span-2' : ''}>
                        <div className="flex items-center justify-between mb-1.5 px-1 gap-2">
                          <label htmlFor={`vault-${meta.provider}`} className="text-[9px] font-bold text-slate-500 uppercase tracking-widest">
                            {meta.label}
                          </label>
                          {!canReadVault ? (
                            <span className="text-[8px] text-slate-500 font-mono">Hidden (RBAC)</span>
                          ) : vaultLoading ? (
                            <span className="text-[8px] text-slate-500 font-mono">Checking...</span>
                          ) : vaultError ? (
                            <span className="text-[8px] text-alert-red font-mono">Status Error</span>
                          ) : isConfigured ? (
                            <div className="flex items-center gap-1.5">
                              <span className="text-[8px] text-cyber-lime font-mono font-bold">
                                🔒 Vault ({maskedPreview || 'configured'})
                              </span>
                              {canDeleteVault && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setRevokeError(null);
                                    setRevokeTarget({ provider: meta.provider, label: meta.label });
                                  }}
                                  title={`Revoke ${meta.label}`}
                                  aria-label={`Revoke ${meta.label}`}
                                  className="text-slate-500 hover:text-alert-red transition-colors p-0.5"
                                >
                                  <Trash2 className="w-3 h-3" />
                                </button>
                              )}
                            </div>
                          ) : (
                            <span className="text-[8px] text-slate-600">Not Set</span>
                          )}
                        </div>
                        <div className="flex gap-2">
                          <input
                            id={`vault-${meta.provider}`}
                            type="password"
                            autoComplete="new-password"
                            disabled={inputDisabled}
                            className={`flex-1 bg-ink/40 border ${
                              local.hexstrikeMode === meta.modeId ? meta.borderActiveClass : 'border-white/10'
                            } text-white p-3 rounded-xl outline-none transition-all font-mono text-xs placeholder:text-slate-700 focus:border-cyan-400/50 disabled:opacity-50`}
                            value={typedValue}
                            onChange={(e) =>
                              setSecretInputs((prev) => ({ ...prev, [meta.provider]: e.target.value }))
                            }
                            placeholder={
                              !canCreateVault
                                ? 'Requires vault:secret:create'
                                : isConfigured
                                ? `Configured (${maskedPreview || 'Vault'}) — enter new to replace`
                                : meta.placeholder
                            }
                          />
                          {canCreateVault && (
                            <button
                              type="button"
                              disabled={inputDisabled || !typedValue.trim()}
                              onClick={() => void handleStoreSingleSecret(meta.provider, meta.label)}
                              aria-label={`Store ${meta.label}`}
                              className="px-3 py-2 bg-nexus-blue/20 hover:bg-nexus-blue text-nexus-blue hover:text-white border border-nexus-blue/30 rounded-xl text-[10px] font-black uppercase tracking-wider disabled:opacity-40 shrink-0"
                            >
                              {savingVaultProvider === meta.provider ? '...' : 'Store'}
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </section>

          {status && (
            <div
              role="status"
              className={`p-4 rounded-2xl text-[11px] font-bold border transition-all ${
                status.type === 'error'
                  ? 'bg-alert-red/10 border-alert-red/40 text-alert-red'
                  : status.type === 'success'
                  ? 'bg-cyber-lime/10 border-cyber-lime/30 text-cyber-lime'
                  : 'bg-nexus-blue/10 border-nexus-blue/30 text-nexus-blue'
              }`}
            >
              <div className="flex items-center gap-2">
                {status.type === 'success' ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : (
                  <AlertCircle className="w-4 h-4 shrink-0" />
                )}
                <span>{status.message}</span>
              </div>
            </div>
          )}
            </>
          )}
        </div>

        {/* Modal Footer */}
        <div className="p-6 bg-ink/30 border-t border-white/5 flex flex-wrap items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2">
            <div
              className={`w-2 h-2 rounded-full animate-heartbeat ${
                backendOnline ? 'bg-cyber-lime shadow-[0_0_8px_#00f0c8]' : 'bg-alert-red shadow-[0_0_8px_#ff2255]'
              }`}
            />
            <span className="text-[10px] font-bold text-text-dim uppercase tracking-tighter">
              Handshake: {backendOnline ? 'NOMINAL' : 'WAITING'}
            </span>
          </div>
          <div className="flex gap-3">
            {canAccessOrgSettings && activeSection === 'system' ? (
              <>
                <button
                  type="button"
                  onClick={test}
                  className="px-6 py-2.5 bg-deep hover:bg-slate-900 text-slate-400 hover:text-white border border-white/10 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all active:scale-95 disabled:opacity-50 flex items-center gap-2"
                  disabled={testing || saving}
                >
                  <RefreshCw className={`w-3 h-3 ${testing ? 'animate-spin' : ''}`} /> Test Link
                </button>
                <button
                  type="button"
                  onClick={save}
                  disabled={saving || testing || (!canUpdateConfig && !canCreateVault)}
                  className="px-8 py-2.5 bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white rounded-xl text-[10px] font-black uppercase tracking-widest transition-all active:scale-95 shadow-lg shadow-cyan-500/10 flex items-center gap-2 disabled:opacity-50"
                >
                  <Save className="w-3 h-3" /> {saving ? 'Syncing...' : 'Sync Config'}
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={handleClose}
                className="px-6 py-2.5 bg-deep hover:bg-slate-900 text-slate-300 hover:text-white border border-white/10 rounded-xl text-[10px] font-black uppercase tracking-wider transition-all cursor-pointer"
              >
                Close
              </button>
            )}
          </div>
        </div>
      </div>

      <ConfirmDialog
        open={!!revokeTarget}
        title="Revoke Encrypted Credential"
        message={
          revokeTarget
            ? `Permanently delete the encrypted ${revokeTarget.label} credential from organization ${orgId || 'current'} Vault?`
            : ''
        }
        confirmLabel="Revoke Credential"
        danger={true}
        busy={revoking}
        error={revokeError}
        onConfirm={() => void confirmRevokeCredential()}
        onCancel={() => {
          if (!revoking) {
            setRevokeTarget(null);
            setRevokeError(null);
          }
        }}
      />
    </div>
  );
}
