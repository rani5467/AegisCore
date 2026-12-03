import type { ActiveTenantContext } from '../types/tenant';
import { Permission, hasPermission } from './permissions';

/**
 * Shared dual-scope and organization-scope permission evaluators matching
 * backend `soc.py`, `soc_enterprise.py`, and `rbac.py` authorization rules.
 * Never invents new permission keys or platform-admin tenant bypasses.
 */

export function hasActiveTenantContext(ctx: ActiveTenantContext | null | undefined): boolean {
  return Boolean(ctx && ctx.organization_id);
}

export function canReadSocData(
  ctx: ActiveTenantContext | null | undefined,
  effectivePermissions: readonly string[],
  isDemoMode = false,
): boolean {
  if (isDemoMode || !ctx || !ctx.organization_id) return false;
  if (ctx.workspace_id) {
    return hasPermission(effectivePermissions, Permission.INCIDENT_READ);
  }
  return hasPermission(effectivePermissions, Permission.ORG_READ);
}

export function canMutateSocData(
  ctx: ActiveTenantContext | null | undefined,
  effectivePermissions: readonly string[],
  isDemoMode = false,
): boolean {
  if (isDemoMode || !ctx || !ctx.organization_id) return false;
  if (ctx.workspace_id) {
    return hasPermission(effectivePermissions, Permission.INCIDENT_UPDATE);
  }
  return hasPermission(effectivePermissions, Permission.ORG_UPDATE);
}

export function canCreateIncident(
  ctx: ActiveTenantContext | null | undefined,
  effectivePermissions: readonly string[],
  isDemoMode = false,
): boolean {
  if (isDemoMode || !ctx || !ctx.organization_id) return false;
  if (ctx.workspace_id) {
    return hasPermission(effectivePermissions, Permission.INCIDENT_CREATE);
  }
  return hasPermission(effectivePermissions, Permission.ORG_UPDATE);
}

export function canReadAuditLogs(
  ctx: ActiveTenantContext | null | undefined,
  effectivePermissions: readonly string[],
  isDemoMode = false,
): boolean {
  if (isDemoMode || !ctx || !ctx.organization_id) return false;
  return hasPermission(effectivePermissions, Permission.ORG_AUDIT_READ);
}

export function canReadAutomationRules(
  ctx: ActiveTenantContext | null | undefined,
  effectivePermissions: readonly string[],
  isDemoMode = false,
): boolean {
  if (isDemoMode || !ctx || !ctx.organization_id) return false;
  return hasPermission(effectivePermissions, Permission.AUTOMATION_RULE_READ);
}

export function canCreateAutomationRules(
  ctx: ActiveTenantContext | null | undefined,
  effectivePermissions: readonly string[],
  isDemoMode = false,
): boolean {
  if (isDemoMode || !ctx || !ctx.organization_id) return false;
  return hasPermission(effectivePermissions, Permission.AUTOMATION_RULE_CREATE);
}

export function canDeleteAutomationRules(
  ctx: ActiveTenantContext | null | undefined,
  effectivePermissions: readonly string[],
  isDemoMode = false,
): boolean {
  if (isDemoMode || !ctx || !ctx.organization_id) return false;
  return hasPermission(effectivePermissions, Permission.AUTOMATION_RULE_DELETE);
}

export function isWorkspaceScoped(ctx: ActiveTenantContext | null | undefined): boolean {
  return Boolean(ctx && ctx.organization_id && ctx.workspace_id);
}

export function isWsEventForCurrentTenant(
  ev: any,
  tenantEpoch: number,
  activeContext: ActiveTenantContext | null | undefined,
): boolean {
  if (!ev || typeof ev !== 'object') return false;
  if (ev._tenantEpoch !== undefined && ev._tenantEpoch !== tenantEpoch) return false;
  if (ev._orgId !== undefined) {
    if (!activeContext?.organization_id || ev._orgId !== activeContext.organization_id) {
      return false;
    }
  }
  if (ev._wsId !== undefined && activeContext?.workspace_id !== undefined && ev._wsId !== activeContext.workspace_id) {
    return false;
  }
  // Defense-in-depth: also reject payloads that explicitly carry mismatched tenant IDs
  const payloadOrg = ev.data?.organization_id ?? ev.data?.data?.organization_id;
  if (payloadOrg && activeContext?.organization_id && payloadOrg !== activeContext.organization_id) {
    return false;
  }
  const payloadWs = ev.data?.workspace_id ?? ev.data?.data?.workspace_id;
  if (payloadWs && activeContext?.workspace_id && payloadWs !== activeContext.workspace_id) {
    return false;
  }
  return true;
}
