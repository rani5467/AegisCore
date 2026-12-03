import React from 'react';
import { useTenant } from '../context/TenantContext';
import {
  hasAllPermissions,
  hasAnyPermission,
  hasPermission,
  PermissionKey,
} from '../utils/permissions';

interface CanProps {
  permission?: PermissionKey | string;
  permissions?: readonly (PermissionKey | string)[];
  requireAll?: boolean;
  effectivePermissions?: readonly string[];
  fallback?: React.ReactNode;
  children: React.ReactNode;
}

export function Can({
  permission,
  permissions,
  requireAll = false,
  effectivePermissions: propPermissions,
  fallback = null,
  children,
}: CanProps) {
  const tenant = useTenant();
  const perms = propPermissions ?? tenant.effectivePermissions;

  // Fail closed while permissions are loading or unavailable
  if (propPermissions === undefined && (tenant.tenantLoading || tenant.isDemoMode || !tenant.activeContext)) {
    return <>{fallback}</>;
  }

  let allowed = false;
  if (permission) {
    allowed = hasPermission(perms, permission);
  } else if (permissions && permissions.length > 0) {
    allowed = requireAll
      ? hasAllPermissions(perms, permissions)
      : hasAnyPermission(perms, permissions);
  }

  return allowed ? <>{children}</> : <>{fallback}</>;
}

export default Can;
