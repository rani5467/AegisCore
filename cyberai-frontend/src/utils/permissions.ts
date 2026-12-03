/**
 * Canonical 56 RBAC permission keys matching `backend/app/core/rbac.py` verbatim.
 *
 * IMPORTANT:
 * - Never add new keys here without updating backend RBAC first.
 * - Never duplicate role-to-permission mappings in frontend code; effective
 *   permissions MUST always come from the authenticated backend `/api/v1/auth/context`.
 */
export const Permission = {
  // DOMAIN 1: ORGANIZATION MANAGEMENT (9)
  ORG_READ: 'org:read',
  ORG_UPDATE: 'org:update',
  ORG_DELETE: 'org:delete',
  ORG_BILLING_MANAGE: 'org:billing:manage',
  ORG_MEMBERS_READ: 'org:members:read',
  ORG_MEMBERS_INVITE: 'org:members:invite',
  ORG_MEMBERS_UPDATE: 'org:members:update',
  ORG_MEMBERS_REMOVE: 'org:members:remove',
  ORG_AUDIT_READ: 'org:audit:read',

  // DOMAIN 2: WORKSPACE MANAGEMENT (8)
  WS_CREATE: 'ws:create',
  WS_READ: 'ws:read',
  WS_UPDATE: 'ws:update',
  WS_DELETE: 'ws:delete',
  WS_MEMBERS_READ: 'ws:members:read',
  WS_MEMBERS_MANAGE: 'ws:members:manage',
  WS_WHITELIST_READ: 'ws:whitelist:read',
  WS_WHITELIST_UPDATE: 'ws:whitelist:update',

  // DOMAIN 3: VAULT & SECRETS MANAGEMENT (5)
  VAULT_METADATA_READ: 'vault:metadata:read',
  VAULT_SECRET_CREATE: 'vault:secret:create',
  VAULT_SECRET_REVEAL: 'vault:secret:reveal',
  VAULT_SECRET_ROTATE: 'vault:secret:rotate',
  VAULT_SECRET_DELETE: 'vault:secret:delete',

  // DOMAIN 4: AUTOMATION RULES MANAGEMENT (5)
  AUTOMATION_RULE_READ: 'automation:rule:read',
  AUTOMATION_RULE_CREATE: 'automation:rule:create',
  AUTOMATION_RULE_MODIFY: 'automation:rule:modify',
  AUTOMATION_RULE_DELETE: 'automation:rule:delete',
  AUTOMATION_RULE_TRIGGER: 'automation:rule:trigger',

  // DOMAIN 5: VULNERABILITY & SCAN MANAGEMENT (6)
  SCAN_READ: 'scan:read',
  SCAN_LAUNCH_PASSIVE: 'scan:launch:passive',
  SCAN_LAUNCH_ACTIVE: 'scan:launch:active',
  SCAN_CANCEL: 'scan:cancel',
  VULN_TRIAGE: 'vuln:triage',
  VULN_EXPORT: 'vuln:export',

  // DOMAIN 6: RED TEAM & OFFENSIVE OPERATIONS (6)
  RED_PROFILE_MANAGE: 'red:profile:manage',
  RED_PAYLOAD_GENERATE: 'red:payload:generate',
  RED_EXPLOIT_EXECUTE: 'red:exploit:execute',
  RED_C2_CONTROL: 'red:c2:control',
  RED_LOOT_READ: 'red:loot:read',
  RED_LOOT_EXPORT: 'red:loot:export',

  // DOMAIN 7: BLUE TEAM & WORKSPACE INCIDENT RESPONSE (6)
  INCIDENT_READ: 'incident:read',
  INCIDENT_CREATE: 'incident:create',
  INCIDENT_UPDATE: 'incident:update',
  INCIDENT_CONTAINMENT: 'incident:containment',
  SIEM_RULE_MANAGE: 'siem:rule:manage',
  FORENSICS_ANALYZE: 'forensics:analyze',

  // DOMAIN 8: NEXUS AI AGENT & EXECGATE PRIVILEGED TOOLS (11)
  NEXUS_MISSION_READ: 'nexus:mission:read',
  NEXUS_MISSION_PLAN: 'nexus:mission:plan',
  NEXUS_MISSION_START: 'nexus:mission:start',
  NEXUS_MISSION_ABORT: 'nexus:mission:abort',
  NEXUS_HITL_APPROVE: 'nexus:hitl:approve',
  NEXUS_MEMORY_READ: 'nexus:memory:read',
  NEXUS_MEMORY_PURGE: 'nexus:memory:purge',
  EXECGATE_TIER1_RUN: 'execgate:tier1:run',
  EXECGATE_TIER2_RUN: 'execgate:tier2:run',
  EXECGATE_TIER3_RUN: 'execgate:tier3:run',
  EXECGATE_TERMINAL: 'execgate:terminal',
} as const;

export type PermissionKey = typeof Permission[keyof typeof Permission];

/**
 * Fail-closed permission check against server-provided effective permissions.
 * Returns false whenever permissions are missing, empty, or loading.
 */
export function hasPermission(
  effectivePermissions: readonly string[] | null | undefined,
  permission: PermissionKey | string | null | undefined,
): boolean {
  if (!permission || !Array.isArray(effectivePermissions) || effectivePermissions.length === 0) {
    return false;
  }
  return effectivePermissions.includes(permission);
}

export function hasAnyPermission(
  effectivePermissions: readonly string[] | null | undefined,
  permissions: readonly (PermissionKey | string)[],
): boolean {
  if (!Array.isArray(permissions) || permissions.length === 0) return false;
  return permissions.some((p) => hasPermission(effectivePermissions, p));
}

export function hasAllPermissions(
  effectivePermissions: readonly string[] | null | undefined,
  permissions: readonly (PermissionKey | string)[],
): boolean {
  if (!Array.isArray(permissions) || permissions.length === 0) return false;
  return permissions.every((p) => hasPermission(effectivePermissions, p));
}
