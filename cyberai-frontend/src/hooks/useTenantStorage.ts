import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useTenant } from '../context/TenantContext';
import type { TenantSelectors } from '../types/tenant';
import {
  getTenantStorageKey,
  readTenantStorageItem,
  readTenantStorageJson,
  removeTenantStorageItem,
  writeTenantStorageItem,
  writeTenantStorageJson,
} from '../utils/tenantStorage';

interface UseTenantStorageOptions<T> {
  isRawString?: boolean;
  transformBeforeSave?: (val: T) => T;
}

/**
 * React state backed by `(orgId, wsId)`-namespaced `localStorage`.
 * Prevents cross-tenant overwrites when tenant context changes and isolates Demo Mode.
 */
export function useTenantStorage<T>(
  baseKey: string,
  fallback: T,
  options?: UseTenantStorageOptions<T>,
): [T, React.Dispatch<React.SetStateAction<T>>, () => void] {
  const { activeContext, isDemoMode } = useTenant();
  const isRawString = options?.isRawString ?? false;
  const transformBeforeSave = options?.transformBeforeSave;

  const selectors: TenantSelectors | undefined = useMemo(() => {
    if (isDemoMode) {
      return { orgId: null, wsId: null };
    }
    if (activeContext?.organization_id) {
      return {
        orgId: activeContext.organization_id,
        wsId: activeContext.workspace_id ?? null,
      };
    }
    return undefined;
  }, [isDemoMode, activeContext?.organization_id, activeContext?.workspace_id]);

  const scopeKey = getTenantStorageKey(baseKey, selectors);

  const readForScope = useCallback((): T => {
    if (isRawString) {
      const raw = readTenantStorageItem(baseKey, selectors);
      return (raw !== null ? raw : fallback) as unknown as T;
    }
    return readTenantStorageJson<T>(baseKey, fallback, selectors);
  }, [baseKey, fallback, isRawString, selectors]);

  const [value, setValue] = useState<T>(() => readForScope());
  const loadedScopeRef = useRef<string | null>(scopeKey);

  useEffect(() => {
    if (loadedScopeRef.current !== scopeKey) {
      loadedScopeRef.current = scopeKey;
      setValue(readForScope());
      return;
    }
    const nextToPersist = transformBeforeSave ? transformBeforeSave(value) : value;
    if (isRawString) {
      writeTenantStorageItem(baseKey, String(nextToPersist ?? ''), selectors);
    } else {
      writeTenantStorageJson(baseKey, nextToPersist, selectors);
    }
  }, [value, scopeKey, baseKey, isRawString, selectors, readForScope, transformBeforeSave]);

  const clearValue = useCallback(() => {
    setValue(fallback);
    removeTenantStorageItem(baseKey, selectors);
  }, [baseKey, fallback, selectors]);

  return [value, setValue, clearValue];
}
