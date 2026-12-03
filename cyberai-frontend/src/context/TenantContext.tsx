import React, { createContext, useContext } from 'react';
import type {
  ActiveTenantContext,
  OrganizationMembershipInfo,
  UserInfo,
  WorkspaceMembershipInfo,
} from '../types/tenant';
import { hasPermission, PermissionKey } from '../utils/permissions';

export interface TenantContextValue {
  user: UserInfo | null;
  organizations: OrganizationMembershipInfo[];
  workspaces: WorkspaceMembershipInfo[];
  activeContext: ActiveTenantContext | null;
  effectivePermissions: string[];
  tenantSelectionRequired: boolean;
  tenantLoading: boolean;
  tenantError: string | null;
  tenantEpoch: number;
  isDemoMode: boolean;
  selectOrganization: (orgId: string) => Promise<boolean>;
  selectWorkspace: (wsId: string | null) => Promise<boolean>;
  can: (permission: PermissionKey | string) => boolean;
}

const FAIL_CLOSED_DEFAULT: TenantContextValue = {
  user: null,
  organizations: [],
  workspaces: [],
  activeContext: null,
  effectivePermissions: [],
  tenantSelectionRequired: false,
  tenantLoading: false,
  tenantError: null,
  tenantEpoch: 0,
  isDemoMode: false,
  selectOrganization: async () => false,
  selectWorkspace: async () => false,
  can: () => false,
};

const TenantContext = createContext<TenantContextValue>(FAIL_CLOSED_DEFAULT);

export function TenantProvider({
  value,
  children,
}: {
  value: Omit<TenantContextValue, 'can'>;
  children: React.ReactNode;
}) {
  const perms = value.tenantLoading || value.isDemoMode || !value.activeContext
    ? []
    : value.effectivePermissions;

  const ctxValue: TenantContextValue = {
    ...value,
    effectivePermissions: perms,
    can: (permission: PermissionKey | string) => hasPermission(perms, permission),
  };

  return <TenantContext.Provider value={ctxValue}>{children}</TenantContext.Provider>;
}

export function useTenant(): TenantContextValue {
  return useContext(TenantContext);
}
