import { getActiveTenantSelectors } from '../services/api';
import type { TenantSelectors } from '../types/tenant';

export const SELECTED_ORG_KEY = 'aegiscore_selected_org';
export const SELECTED_WS_KEY = 'aegiscore_selected_ws';
export const TENANT_STORAGE_PREFIX = 'aegiscore::tenant::';

/**
 * Tenant-owned localStorage base keys.
 * Each key is namespaced by `(orgId, wsId)` so switching workspaces preserves
 * per-workspace history without cross-tenant leakage.
 * Global user preferences (`cyberai_cfg`, `cyberai_fav_tools`) remain global.
 */
export const TENANT_SCOPED_STORAGE_KEYS = [
  'cyberai_scan_history',
  'cyberai_terminal_history',
  'cyberai_active_target',
  'cyberai_exploit_bookmarks',
  'cyberai_payload_history',
] as const;

function normalizeSelectors(selectors?: TenantSelectors | null): { orgId: string | null; wsId: string | null } {
  const source = selectors ?? getActiveTenantSelectors();
  const orgId = source?.orgId && source.orgId.trim() ? source.orgId.trim() : null;
  const wsId = source?.wsId && source.wsId.trim() ? source.wsId.trim() : null;
  return { orgId, wsId };
}

export function getTenantStorageKey(
  baseKey: string,
  selectors?: TenantSelectors | null,
): string | null {
  const { orgId, wsId } = normalizeSelectors(selectors);
  if (!orgId) {
    return null;
  }
  const wsSegment = wsId ? encodeURIComponent(wsId) : '__org__';
  return `${TENANT_STORAGE_PREFIX}${encodeURIComponent(orgId)}::${wsSegment}::${baseKey}`;
}

export function readTenantStorageItem(
  baseKey: string,
  selectors?: TenantSelectors | null,
): string | null {
  try {
    const key = getTenantStorageKey(baseKey, selectors);
    if (!key) return null;
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

export function writeTenantStorageItem(
  baseKey: string,
  value: string,
  selectors?: TenantSelectors | null,
): void {
  try {
    const key = getTenantStorageKey(baseKey, selectors);
    if (!key) return;
    localStorage.setItem(key, value);
  } catch {
    // Ignore storage quota / disabled storage errors
  }
}

export function removeTenantStorageItem(
  baseKey: string,
  selectors?: TenantSelectors | null,
): void {
  try {
    const key = getTenantStorageKey(baseKey, selectors);
    if (!key) return;
    localStorage.removeItem(key);
  } catch {
    // Ignore
  }
}

export function readTenantStorageJson<T>(
  baseKey: string,
  fallback: T,
  selectors?: TenantSelectors | null,
): T {
  try {
    const raw = readTenantStorageItem(baseKey, selectors);
    if (raw === null) return fallback;
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function writeTenantStorageJson(
  baseKey: string,
  value: unknown,
  selectors?: TenantSelectors | null,
): void {
  try {
    writeTenantStorageItem(baseKey, JSON.stringify(value), selectors);
  } catch {
    // Ignore serialization / quota errors
  }
}

export function getSavedTenantPreference(): { orgId: string | null; wsId: string | null } {
  try {
    const orgId = localStorage.getItem(SELECTED_ORG_KEY);
    const wsId = localStorage.getItem(SELECTED_WS_KEY);
    return {
      orgId: orgId && orgId.trim() ? orgId.trim() : null,
      wsId: wsId && wsId.trim() ? wsId.trim() : null,
    };
  } catch {
    return { orgId: null, wsId: null };
  }
}

export function saveTenantPreference(orgId: string | null, wsId: string | null): void {
  try {
    if (orgId) {
      localStorage.setItem(SELECTED_ORG_KEY, orgId);
    } else {
      localStorage.removeItem(SELECTED_ORG_KEY);
    }
    if (wsId) {
      localStorage.setItem(SELECTED_WS_KEY, wsId);
    } else {
      localStorage.removeItem(SELECTED_WS_KEY);
    }
  } catch {
    // Ignore storage quota / disabled storage errors
  }
}

export function clearTenantPreference(): void {
  try {
    localStorage.removeItem(SELECTED_ORG_KEY);
    localStorage.removeItem(SELECTED_WS_KEY);
  } catch {
    // Ignore
  }
}

export function clearTenantScopedStorage(options?: { includeNamespaced?: boolean }): void {
  try {
    for (const key of TENANT_SCOPED_STORAGE_KEYS) {
      localStorage.removeItem(key);
    }
    if (options?.includeNamespaced) {
      const toDelete: string[] = [];
      for (let i = 0; i < localStorage.length; i += 1) {
        const key = localStorage.key(i);
        if (key && key.startsWith(TENANT_STORAGE_PREFIX)) {
          toDelete.push(key);
        }
      }
      for (const key of toDelete) {
        localStorage.removeItem(key);
      }
    }
  } catch {
    // Ignore
  }
}
