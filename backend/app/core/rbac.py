"""
AegisCore Centralized Role-Based Access Control (RBAC) Permission Engine.

Phase 3B.2.2 Authoritative Implementation.
Enforces centralized, fail-closed, deny-by-default, tenant-aware authorization.
"""

from dataclasses import dataclass
from enum import Enum
import logging
from types import MappingProxyType
from typing import Any, Mapping, Optional
import uuid

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.tenant_context import (
    TenantContext,
    get_tenant_context,
    get_validated_tenant_context,
)
from app.db import models
from app.db.session import get_db

logger = logging.getLogger("aegiscore.rbac")


class Scope(str, Enum):
    ORGANIZATION = "ORGANIZATION"
    WORKSPACE = "WORKSPACE"


class SensitivityClass(str, Enum):
    LOW = "LOW"
    STANDARD = "STANDARD"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"
    CRITICAL = "CRITICAL"


class OwnershipModel(str, Enum):
    ORGANIZATION_ONLY = "organization_only"
    WORKSPACE_ONLY = "workspace_only"
    INCIDENT_DUAL_SCOPED = "incident_dual_scoped"
    AUDIT_LOG_SCOPED = "audit_log_scoped"


class Permission(str, Enum):
    # DOMAIN 1: ORGANIZATION MANAGEMENT
    ORG_READ = "org:read"
    ORG_UPDATE = "org:update"
    ORG_DELETE = "org:delete"
    ORG_BILLING_MANAGE = "org:billing:manage"
    ORG_MEMBERS_READ = "org:members:read"
    ORG_MEMBERS_INVITE = "org:members:invite"
    ORG_MEMBERS_UPDATE = "org:members:update"
    ORG_MEMBERS_REMOVE = "org:members:remove"
    ORG_AUDIT_READ = "org:audit:read"

    # DOMAIN 2: WORKSPACE MANAGEMENT
    WS_CREATE = "ws:create"
    WS_READ = "ws:read"
    WS_UPDATE = "ws:update"
    WS_DELETE = "ws:delete"
    WS_MEMBERS_READ = "ws:members:read"
    WS_MEMBERS_MANAGE = "ws:members:manage"
    WS_WHITELIST_READ = "ws:whitelist:read"
    WS_WHITELIST_UPDATE = "ws:whitelist:update"

    # DOMAIN 3: VAULT & SECRETS MANAGEMENT
    VAULT_METADATA_READ = "vault:metadata:read"
    VAULT_SECRET_CREATE = "vault:secret:create"
    VAULT_SECRET_REVEAL = "vault:secret:reveal"
    VAULT_SECRET_ROTATE = "vault:secret:rotate"
    VAULT_SECRET_DELETE = "vault:secret:delete"

    # DOMAIN 4: AUTOMATION RULES MANAGEMENT
    AUTOMATION_RULE_READ = "automation:rule:read"
    AUTOMATION_RULE_CREATE = "automation:rule:create"
    AUTOMATION_RULE_MODIFY = "automation:rule:modify"
    AUTOMATION_RULE_DELETE = "automation:rule:delete"
    AUTOMATION_RULE_TRIGGER = "automation:rule:trigger"

    # DOMAIN 5: VULNERABILITY & SCAN MANAGEMENT
    SCAN_READ = "scan:read"
    SCAN_LAUNCH_PASSIVE = "scan:launch:passive"
    SCAN_LAUNCH_ACTIVE = "scan:launch:active"
    SCAN_CANCEL = "scan:cancel"
    VULN_TRIAGE = "vuln:triage"
    VULN_EXPORT = "vuln:export"

    # DOMAIN 6: RED TEAM & OFFENSIVE OPERATIONS
    RED_PROFILE_MANAGE = "red:profile:manage"
    RED_PAYLOAD_GENERATE = "red:payload:generate"
    RED_EXPLOIT_EXECUTE = "red:exploit:execute"
    RED_C2_CONTROL = "red:c2:control"
    RED_LOOT_READ = "red:loot:read"
    RED_LOOT_EXPORT = "red:loot:export"

    # DOMAIN 7: BLUE TEAM & WORKSPACE INCIDENT RESPONSE
    INCIDENT_READ = "incident:read"
    INCIDENT_CREATE = "incident:create"
    INCIDENT_UPDATE = "incident:update"
    INCIDENT_CONTAINMENT = "incident:containment"
    SIEM_RULE_MANAGE = "siem:rule:manage"
    FORENSICS_ANALYZE = "forensics:analyze"

    # DOMAIN 8: NEXUS AI AGENT & EXECGATE PRIVILEGED TOOLS
    NEXUS_MISSION_READ = "nexus:mission:read"
    NEXUS_MISSION_PLAN = "nexus:mission:plan"
    NEXUS_MISSION_START = "nexus:mission:start"
    NEXUS_MISSION_ABORT = "nexus:mission:abort"
    NEXUS_HITL_APPROVE = "nexus:hitl:approve"
    NEXUS_MEMORY_READ = "nexus:memory:read"
    NEXUS_MEMORY_PURGE = "nexus:memory:purge"
    EXECGATE_TIER1_RUN = "execgate:tier1:run"
    EXECGATE_TIER2_RUN = "execgate:tier2:run"
    EXECGATE_TIER3_RUN = "execgate:tier3:run"
    EXECGATE_TERMINAL = "execgate:terminal"


@dataclass(frozen=True)
class PermissionMetadata:
    key: str
    scope: Scope
    description: str
    resource_category: str
    sensitivity: SensitivityClass
    requires_hitl: bool = False
    approver_scope: Optional[Scope] = None


# ── Authoritative Complete Permission Registry (All 56 Permissions) ───────────
PERMISSION_REGISTRY: Mapping[str, PermissionMetadata] = MappingProxyType({
    # ── Domain 1: Organization Management (9 permissions) ──────────────────────
    Permission.ORG_READ.value: PermissionMetadata(
        key="org:read",
        scope=Scope.ORGANIZATION,
        description="Read organization profile, subscription tier, and tenant quotas",
        resource_category="Organization",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.ORG_UPDATE.value: PermissionMetadata(
        key="org:update",
        scope=Scope.ORGANIZATION,
        description="Update organization profile, display name, and tenant configuration",
        resource_category="Organization",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.ORG_DELETE.value: PermissionMetadata(
        key="org:delete",
        scope=Scope.ORGANIZATION,
        description="Soft-delete or archive entire organization tenant and child resources",
        resource_category="Organization",
        sensitivity=SensitivityClass.CRITICAL,
    ),
    Permission.ORG_BILLING_MANAGE.value: PermissionMetadata(
        key="org:billing:manage",
        scope=Scope.ORGANIZATION,
        description="Manage payment methods, invoices, subscription tiers, and seat limits",
        resource_category="Organization",
        sensitivity=SensitivityClass.RESTRICTED,
    ),
    Permission.ORG_MEMBERS_READ.value: PermissionMetadata(
        key="org:members:read",
        scope=Scope.ORGANIZATION,
        description="List all organization member accounts and their assigned tenant roles",
        resource_category="OrganizationMembership",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.ORG_MEMBERS_INVITE.value: PermissionMetadata(
        key="org:members:invite",
        scope=Scope.ORGANIZATION,
        description="Invite new users to join the organization tenant",
        resource_category="OrganizationMembership",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.ORG_MEMBERS_UPDATE.value: PermissionMetadata(
        key="org:members:update",
        scope=Scope.ORGANIZATION,
        description="Modify assigned organization roles of existing members",
        resource_category="OrganizationMembership",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.ORG_MEMBERS_REMOVE.value: PermissionMetadata(
        key="org:members:remove",
        scope=Scope.ORGANIZATION,
        description="Revoke membership and expel user from organization tenant",
        resource_category="OrganizationMembership",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.ORG_AUDIT_READ.value: PermissionMetadata(
        key="org:audit:read",
        scope=Scope.ORGANIZATION,
        description="Query and inspect organization-wide security audit logs",
        resource_category="AuditLog",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),

    # ── Domain 2: Workspace Management (8 permissions) ─────────────────────────
    Permission.WS_CREATE.value: PermissionMetadata(
        key="ws:create",
        scope=Scope.ORGANIZATION,
        description="Provision a new workspace within the active organization",
        resource_category="Workspace",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.WS_READ.value: PermissionMetadata(
        key="ws:read",
        scope=Scope.WORKSPACE,
        description="Read workspace operational metadata and status overview",
        resource_category="Workspace",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.WS_UPDATE.value: PermissionMetadata(
        key="ws:update",
        scope=Scope.WORKSPACE,
        description="Update workspace configuration, operational tags, and display name",
        resource_category="Workspace",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.WS_DELETE.value: PermissionMetadata(
        key="ws:delete",
        scope=Scope.WORKSPACE,
        description="Archive or delete workspace and its operational project data",
        resource_category="Workspace",
        sensitivity=SensitivityClass.CRITICAL,
    ),
    Permission.WS_MEMBERS_READ.value: PermissionMetadata(
        key="ws:members:read",
        scope=Scope.WORKSPACE,
        description="List assigned operational members and roles within the workspace",
        resource_category="WorkspaceMembership",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.WS_MEMBERS_MANAGE.value: PermissionMetadata(
        key="ws:members:manage",
        scope=Scope.WORKSPACE,
        description="Assign, modify, or remove workspace operational member roles",
        resource_category="WorkspaceMembership",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.WS_WHITELIST_READ.value: PermissionMetadata(
        key="ws:whitelist:read",
        scope=Scope.WORKSPACE,
        description="Inspect authorized target IP addresses, CIDR ranges, and domains",
        resource_category="Workspace",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.WS_WHITELIST_UPDATE.value: PermissionMetadata(
        key="ws:whitelist:update",
        scope=Scope.WORKSPACE,
        description="Define and modify authorized target boundary CIDRs and domains",
        resource_category="Workspace",
        sensitivity=SensitivityClass.CRITICAL,
    ),

    # ── Domain 3: Vault & Secrets Management (5 permissions) ───────────────────
    Permission.VAULT_METADATA_READ.value: PermissionMetadata(
        key="vault:metadata:read",
        scope=Scope.ORGANIZATION,
        description="List credential metadata, names, rotation dates, and key types",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.VAULT_SECRET_CREATE.value: PermissionMetadata(
        key="vault:secret:create",
        scope=Scope.ORGANIZATION,
        description="Store encrypted API tokens, private keys, and environment secrets",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.RESTRICTED,
    ),
    Permission.VAULT_SECRET_REVEAL.value: PermissionMetadata(
        key="vault:secret:reveal",
        scope=Scope.ORGANIZATION,
        description="Decrypt and reveal plaintext secret values",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.CRITICAL,
    ),
    Permission.VAULT_SECRET_ROTATE.value: PermissionMetadata(
        key="vault:secret:rotate",
        scope=Scope.ORGANIZATION,
        description="Cycle cryptographic keys and replace secret plaintext payloads",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.RESTRICTED,
    ),
    Permission.VAULT_SECRET_DELETE.value: PermissionMetadata(
        key="vault:secret:delete",
        scope=Scope.ORGANIZATION,
        description="Permanently purge cryptographic credentials from tenant vault",
        resource_category="VaultCredential",
        sensitivity=SensitivityClass.CRITICAL,
    ),

    # ── Domain 4: Automation Rules Management (5 permissions) ──────────────────
    Permission.AUTOMATION_RULE_READ.value: PermissionMetadata(
        key="automation:rule:read",
        scope=Scope.ORGANIZATION,
        description="Read event-driven security automation rules and triggers",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.AUTOMATION_RULE_CREATE.value: PermissionMetadata(
        key="automation:rule:create",
        scope=Scope.ORGANIZATION,
        description="Author automated defense and alert notification rules",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.AUTOMATION_RULE_MODIFY.value: PermissionMetadata(
        key="automation:rule:modify",
        scope=Scope.ORGANIZATION,
        description="Edit conditions, thresholds, and actions of automation rules",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.AUTOMATION_RULE_DELETE.value: PermissionMetadata(
        key="automation:rule:delete",
        scope=Scope.ORGANIZATION,
        description="Delete security automation rules from organization",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.AUTOMATION_RULE_TRIGGER.value: PermissionMetadata(
        key="automation:rule:trigger",
        scope=Scope.ORGANIZATION,
        description="Manually invoke automated remediation or notification pipelines",
        resource_category="AutomationRule",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),

    # ── Domain 5: Vulnerability & Scan Management (6 permissions) ──────────────
    Permission.SCAN_READ.value: PermissionMetadata(
        key="scan:read",
        scope=Scope.WORKSPACE,
        description="View scan telemetry, port results, and service banners",
        resource_category="ScanResult",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.SCAN_LAUNCH_PASSIVE.value: PermissionMetadata(
        key="scan:launch:passive",
        scope=Scope.WORKSPACE,
        description="Initiate non-intrusive DNS, WHOIS, and OSINT network scans",
        resource_category="ScanResult",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.SCAN_LAUNCH_ACTIVE.value: PermissionMetadata(
        key="scan:launch:active",
        scope=Scope.WORKSPACE,
        description="Launch active port probing, SYN scans, and web fuzzing",
        resource_category="ScanResult",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.SCAN_CANCEL.value: PermissionMetadata(
        key="scan:cancel",
        scope=Scope.WORKSPACE,
        description="Abort and terminate running security scan tasks",
        resource_category="ScanResult",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.VULN_TRIAGE.value: PermissionMetadata(
        key="vuln:triage",
        scope=Scope.WORKSPACE,
        description="Update vulnerability status, severity rating, and false positive flags",
        resource_category="FindingMemory",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.VULN_EXPORT.value: PermissionMetadata(
        key="vuln:export",
        scope=Scope.WORKSPACE,
        description="Export vulnerability reports to CSV, JSON, DefectDojo, and PDF",
        resource_category="FindingMemory",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),

    # ── Domain 6: Red Team & Offensive Operations (6 permissions) ──────────────
    Permission.RED_PROFILE_MANAGE.value: PermissionMetadata(
        key="red:profile:manage",
        scope=Scope.WORKSPACE,
        description="Configure target infrastructure models and attack trees",
        resource_category="TargetProfile",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.RED_PAYLOAD_GENERATE.value: PermissionMetadata(
        key="red:payload:generate",
        scope=Scope.WORKSPACE,
        description="Generate custom exploits, staged shellcode, and delivery macros",
        resource_category="Artifact",
        sensitivity=SensitivityClass.RESTRICTED,
    ),
    Permission.RED_EXPLOIT_EXECUTE.value: PermissionMetadata(
        key="red:exploit:execute",
        scope=Scope.WORKSPACE,
        description="Launch active exploitation against in-scope targets",
        resource_category="TestLedger",
        sensitivity=SensitivityClass.CRITICAL,
    ),
    Permission.RED_C2_CONTROL.value: PermissionMetadata(
        key="red:c2:control",
        scope=Scope.WORKSPACE,
        description="Manage C2 listeners, beacon tasking, and exfiltration channels",
        resource_category="C2Session",
        sensitivity=SensitivityClass.CRITICAL,
    ),
    Permission.RED_LOOT_READ.value: PermissionMetadata(
        key="red:loot:read",
        scope=Scope.WORKSPACE,
        description="Inspect compromised service tokens, hashes, and exfiltrated banners",
        resource_category="Loot",
        sensitivity=SensitivityClass.RESTRICTED,
    ),
    Permission.RED_LOOT_EXPORT.value: PermissionMetadata(
        key="red:loot:export",
        scope=Scope.WORKSPACE,
        description="Export exfiltrated credentials and raw artifacts from workspace",
        resource_category="Loot",
        sensitivity=SensitivityClass.CRITICAL,
    ),

    # ── Domain 7: Blue Team & Incident Response (6 permissions) ────────────────
    Permission.INCIDENT_READ.value: PermissionMetadata(
        key="incident:read",
        scope=Scope.WORKSPACE,
        description="Read workspace incident tickets, timelines, and attack evidence",
        resource_category="Incident",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.INCIDENT_CREATE.value: PermissionMetadata(
        key="incident:create",
        scope=Scope.WORKSPACE,
        description="File and initialize new workspace security incident tickets",
        resource_category="Incident",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.INCIDENT_UPDATE.value: PermissionMetadata(
        key="incident:update",
        scope=Scope.WORKSPACE,
        description="Update incident status, triage severity, and remediation notes",
        resource_category="Incident",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.INCIDENT_CONTAINMENT.value: PermissionMetadata(
        key="incident:containment",
        scope=Scope.WORKSPACE,
        description="Execute active defense response: isolate host, revoke auth tokens, block IP",
        resource_category="Incident",
        sensitivity=SensitivityClass.CRITICAL,
    ),
    Permission.SIEM_RULE_MANAGE.value: PermissionMetadata(
        key="siem:rule:manage",
        scope=Scope.WORKSPACE,
        description="Configure detection rules, threshold alarms, and telemetry routes",
        resource_category="DetectionRule",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.FORENSICS_ANALYZE.value: PermissionMetadata(
        key="forensics:analyze",
        scope=Scope.WORKSPACE,
        description="Analyze memory dumps, disk images, and network PCAPs",
        resource_category="ForensicArtifact",
        sensitivity=SensitivityClass.RESTRICTED,
    ),

    # ── Domain 8: NEXUS AI Agent & ExecGate Privileged Tools (11 permissions) ───
    Permission.NEXUS_MISSION_READ.value: PermissionMetadata(
        key="nexus:mission:read",
        scope=Scope.WORKSPACE,
        description="Inspect AI agent missions, thought chains, action plans, and outcomes",
        resource_category="Mission",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.NEXUS_MISSION_PLAN.value: PermissionMetadata(
        key="nexus:mission:plan",
        scope=Scope.WORKSPACE,
        description="Request LLM strategy formulation and attack plan generation",
        resource_category="Mission",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.NEXUS_MISSION_START.value: PermissionMetadata(
        key="nexus:mission:start",
        scope=Scope.WORKSPACE,
        description="Launch autonomous agent loop executing multi-step tool calls",
        resource_category="Mission",
        sensitivity=SensitivityClass.CRITICAL,
    ),
    Permission.NEXUS_MISSION_ABORT.value: PermissionMetadata(
        key="nexus:mission:abort",
        scope=Scope.WORKSPACE,
        description="Trigger emergency stop on autonomous agent operations",
        resource_category="Mission",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.NEXUS_HITL_APPROVE.value: PermissionMetadata(
        key="nexus:hitl:approve",
        scope=Scope.WORKSPACE,
        description="Sign approval token granting agent permission to execute Tier 3 tool",
        resource_category="Mission",
        sensitivity=SensitivityClass.CRITICAL,
        requires_hitl=True,
        approver_scope=Scope.WORKSPACE,
    ),
    Permission.NEXUS_MEMORY_READ.value: PermissionMetadata(
        key="nexus:memory:read",
        scope=Scope.WORKSPACE,
        description="Query agent episodic memory, learned facts, and RAG vector store",
        resource_category="Mission",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.NEXUS_MEMORY_PURGE.value: PermissionMetadata(
        key="nexus:memory:purge",
        scope=Scope.WORKSPACE,
        description="Purge poisoned or corrupted agent memory vectors",
        resource_category="Mission",
        sensitivity=SensitivityClass.CONFIDENTIAL,
    ),
    Permission.EXECGATE_TIER1_RUN.value: PermissionMetadata(
        key="execgate:tier1:run",
        scope=Scope.WORKSPACE,
        description="Execute passive discovery tools (whois, dig, nmap -sL)",
        resource_category="ToolCommand",
        sensitivity=SensitivityClass.LOW,
    ),
    Permission.EXECGATE_TIER2_RUN.value: PermissionMetadata(
        key="execgate:tier2:run",
        scope=Scope.WORKSPACE,
        description="Execute active network enumeration tools (nmap -sV, ffuf, nikto)",
        resource_category="ToolCommand",
        sensitivity=SensitivityClass.STANDARD,
    ),
    Permission.EXECGATE_TIER3_RUN.value: PermissionMetadata(
        key="execgate:tier3:run",
        scope=Scope.WORKSPACE,
        description="Execute high-risk exploitation tools (Metasploit, kernel exploits)",
        resource_category="ToolCommand",
        sensitivity=SensitivityClass.CRITICAL,
        requires_hitl=True,
        approver_scope=Scope.WORKSPACE,
    ),
    Permission.EXECGATE_TERMINAL.value: PermissionMetadata(
        key="execgate:terminal",
        scope=Scope.WORKSPACE,
        description="Open raw interactive pseudo-terminal session inside container",
        resource_category="TerminalSession",
        sensitivity=SensitivityClass.CRITICAL,
    ),
})

# ── Programmatic Consistency Invariants Asserted at Module Initialization ─────
assert len(PERMISSION_REGISTRY) == 56, f"Expected exactly 56 permissions, found {len(PERMISSION_REGISTRY)}"
assert set(PERMISSION_REGISTRY.keys()) == {p.value for p in Permission}, "Registry bijection mismatch with Permission enum"
for _perm_key, _meta in PERMISSION_REGISTRY.items():
    assert _perm_key == _meta.key, f"Registry key '{_perm_key}' does not match metadata key '{_meta.key}'"
    assert _meta.scope in (Scope.ORGANIZATION, Scope.WORKSPACE), f"Invalid scope on {_perm_key}"
    assert _meta.sensitivity in SensitivityClass, f"Invalid sensitivity on {_perm_key}"
    if _meta.requires_hitl:
        assert _meta.approver_scope is not None, f"Permission {_perm_key} requires HITL but approver_scope is None"


# ── Immutable Role-to-Permission Mappings ─────────────────────────────────────
ROLE_PERMISSIONS_ORG: Mapping[str, frozenset[str]] = MappingProxyType({
    "owner": frozenset({
        Permission.ORG_READ.value,
        Permission.ORG_UPDATE.value,
        Permission.ORG_DELETE.value,
        Permission.ORG_BILLING_MANAGE.value,
        Permission.ORG_MEMBERS_READ.value,
        Permission.ORG_MEMBERS_INVITE.value,
        Permission.ORG_MEMBERS_UPDATE.value,
        Permission.ORG_MEMBERS_REMOVE.value,
        Permission.ORG_AUDIT_READ.value,
        Permission.WS_CREATE.value,
        Permission.VAULT_METADATA_READ.value,
        Permission.VAULT_SECRET_CREATE.value,
        Permission.VAULT_SECRET_REVEAL.value,
        Permission.VAULT_SECRET_ROTATE.value,
        Permission.VAULT_SECRET_DELETE.value,
        Permission.AUTOMATION_RULE_READ.value,
        Permission.AUTOMATION_RULE_CREATE.value,
        Permission.AUTOMATION_RULE_MODIFY.value,
        Permission.AUTOMATION_RULE_DELETE.value,
        Permission.AUTOMATION_RULE_TRIGGER.value,
    }),
    "admin": frozenset({
        Permission.ORG_READ.value,
        Permission.ORG_UPDATE.value,
        Permission.ORG_MEMBERS_READ.value,
        Permission.ORG_MEMBERS_INVITE.value,
        Permission.ORG_MEMBERS_UPDATE.value,
        Permission.ORG_MEMBERS_REMOVE.value,
        Permission.ORG_AUDIT_READ.value,
        Permission.WS_CREATE.value,
        Permission.VAULT_METADATA_READ.value,
        Permission.VAULT_SECRET_CREATE.value,
        Permission.VAULT_SECRET_ROTATE.value,
        Permission.AUTOMATION_RULE_READ.value,
        Permission.AUTOMATION_RULE_CREATE.value,
        Permission.AUTOMATION_RULE_MODIFY.value,
        Permission.AUTOMATION_RULE_DELETE.value,
        Permission.AUTOMATION_RULE_TRIGGER.value,
    }),
    "analyst": frozenset({
        Permission.ORG_READ.value,
        Permission.ORG_MEMBERS_READ.value,
        Permission.ORG_AUDIT_READ.value,
        Permission.AUTOMATION_RULE_READ.value,
    }),
})

ROLE_PERMISSIONS_WS: Mapping[str, frozenset[str]] = MappingProxyType({
    "lead": frozenset({
        Permission.WS_READ.value,
        Permission.WS_UPDATE.value,
        Permission.WS_DELETE.value,
        Permission.WS_MEMBERS_READ.value,
        Permission.WS_MEMBERS_MANAGE.value,
        Permission.WS_WHITELIST_READ.value,
        Permission.WS_WHITELIST_UPDATE.value,
        Permission.SCAN_READ.value,
        Permission.SCAN_LAUNCH_PASSIVE.value,
        Permission.SCAN_LAUNCH_ACTIVE.value,
        Permission.SCAN_CANCEL.value,
        Permission.VULN_TRIAGE.value,
        Permission.VULN_EXPORT.value,
        Permission.RED_PROFILE_MANAGE.value,
        Permission.RED_PAYLOAD_GENERATE.value,
        Permission.RED_EXPLOIT_EXECUTE.value,
        Permission.RED_C2_CONTROL.value,
        Permission.RED_LOOT_READ.value,
        Permission.RED_LOOT_EXPORT.value,
        Permission.INCIDENT_READ.value,
        Permission.INCIDENT_CREATE.value,
        Permission.INCIDENT_UPDATE.value,
        Permission.INCIDENT_CONTAINMENT.value,
        Permission.SIEM_RULE_MANAGE.value,
        Permission.FORENSICS_ANALYZE.value,
        Permission.NEXUS_MISSION_READ.value,
        Permission.NEXUS_MISSION_PLAN.value,
        Permission.NEXUS_MISSION_START.value,
        Permission.NEXUS_MISSION_ABORT.value,
        Permission.NEXUS_HITL_APPROVE.value,
        Permission.NEXUS_MEMORY_READ.value,
        Permission.NEXUS_MEMORY_PURGE.value,
        Permission.EXECGATE_TIER1_RUN.value,
        Permission.EXECGATE_TIER2_RUN.value,
        Permission.EXECGATE_TIER3_RUN.value,
        Permission.EXECGATE_TERMINAL.value,
    }),
    "operator": frozenset({
        Permission.WS_READ.value,
        Permission.WS_MEMBERS_READ.value,
        Permission.WS_WHITELIST_READ.value,
        Permission.SCAN_READ.value,
        Permission.SCAN_LAUNCH_PASSIVE.value,
        Permission.SCAN_LAUNCH_ACTIVE.value,
        Permission.SCAN_CANCEL.value,
        Permission.VULN_TRIAGE.value,
        Permission.VULN_EXPORT.value,
        Permission.RED_PROFILE_MANAGE.value,
        Permission.RED_PAYLOAD_GENERATE.value,
        Permission.RED_EXPLOIT_EXECUTE.value,
        Permission.RED_C2_CONTROL.value,
        Permission.RED_LOOT_READ.value,
        Permission.INCIDENT_READ.value,
        Permission.INCIDENT_CREATE.value,
        Permission.INCIDENT_UPDATE.value,
        Permission.INCIDENT_CONTAINMENT.value,
        Permission.SIEM_RULE_MANAGE.value,
        Permission.FORENSICS_ANALYZE.value,
        Permission.NEXUS_MISSION_READ.value,
        Permission.NEXUS_MISSION_PLAN.value,
        Permission.NEXUS_MISSION_START.value,
        Permission.NEXUS_MISSION_ABORT.value,
        Permission.NEXUS_MEMORY_READ.value,
        Permission.EXECGATE_TIER1_RUN.value,
        Permission.EXECGATE_TIER2_RUN.value,
        Permission.EXECGATE_TIER3_RUN.value,
    }),
    "viewer": frozenset({
        Permission.WS_READ.value,
        Permission.WS_MEMBERS_READ.value,
        Permission.WS_WHITELIST_READ.value,
        Permission.SCAN_READ.value,
        Permission.VULN_EXPORT.value,
        Permission.INCIDENT_READ.value,
        Permission.NEXUS_MISSION_READ.value,
        Permission.NEXUS_MEMORY_READ.value,
    }),
})

# ── Programmatic Role-Mapping Consistency Invariants ───────────────────────────
for _role, _perms in ROLE_PERMISSIONS_ORG.items():
    for _p in _perms:
        assert _p in PERMISSION_REGISTRY, f"Unregistered permission '{_p}' in org role '{_role}'"
        assert PERMISSION_REGISTRY[_p].scope == Scope.ORGANIZATION, f"WS-scoped permission '{_p}' in org role '{_role}'"

for _role, _perms in ROLE_PERMISSIONS_WS.items():
    for _p in _perms:
        assert _p in PERMISSION_REGISTRY, f"Unregistered permission '{_p}' in ws role '{_role}'"
        assert PERMISSION_REGISTRY[_p].scope == Scope.WORKSPACE, f"Org-scoped permission '{_p}' in ws role '{_role}'"


# ── Pure Evaluation Engine ─────────────────────────────────────────────────────
def check_permission(
    ctx: Optional[TenantContext],
    permission: Optional[str],
) -> bool:
    """
    Pure in-memory evaluator: determines whether the provided TenantContext
    holds the requested permission. Never raises exceptions; returns False on
    any invalid state or missing entitlement (fail-closed).
    """
    if ctx is None or not permission:
        return False
    if not ctx.is_valid:
        return False

    meta = PERMISSION_REGISTRY.get(permission)
    if meta is None:
        return False

    if meta.scope == Scope.ORGANIZATION:
        if not ctx.is_organization_scoped or not ctx.organization_role:
            return False
        allowed_perms = ROLE_PERMISSIONS_ORG.get(ctx.organization_role, frozenset())
        return permission in allowed_perms

    elif meta.scope == Scope.WORKSPACE:
        if not ctx.is_workspace_scoped or not ctx.workspace_role:
            return False
        allowed_perms = ROLE_PERMISSIONS_WS.get(ctx.workspace_role, frozenset())
        return permission in allowed_perms

    return False


# ── FastAPI Declarative Dependency Factory ─────────────────────────────────────
def require_permission(
    permission: str,
    scope: Optional[Scope] = None,
):
    """
    FastAPI endpoint dependency enforcing declarative RBAC permissions.
    Derives scope intrinsically from PERMISSION_REGISTRY.
    If an explicit scope argument is provided, any mismatch is rejected with HTTP 500.
    """
    meta = PERMISSION_REGISTRY.get(permission)
    if meta is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"CONFIGURATION_ERROR: Unregistered permission key '{permission}'",
        )

    if scope is not None and scope != meta.scope:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"CONFIGURATION_ERROR: Scope mismatch for '{permission}'. Intrinsic: {meta.scope}, supplied: {scope}",
        )

    def dependency(
        ctx: TenantContext = Depends(get_tenant_context),
        db: Optional[Session] = Depends(get_db),
    ) -> TenantContext:
        ctx.validate()  # 401 if expired

        if meta.scope == Scope.ORGANIZATION:
            if not ctx.is_organization_scoped or not ctx.organization_id:
                log_rbac_denial(db=db, ctx=ctx, permission=permission)
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="TENANT_SCOPE_REQUIRED: Active organization context required",
                )
        elif meta.scope == Scope.WORKSPACE:
            if not ctx.is_workspace_scoped or not ctx.workspace_id:
                log_rbac_denial(db=db, ctx=ctx, permission=permission)
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="TENANT_SCOPE_REQUIRED: Active workspace context required",
                )

        if not check_permission(ctx, permission):
            log_rbac_denial(db=db, ctx=ctx, permission=permission)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"PERMISSION_DENIED: User lacks permission '{permission}'",
            )
        return ctx

    return dependency


def require_org_permission(permission: str):
    """Convenience helper enforcing an Organization-scoped permission."""
    return require_permission(permission, scope=Scope.ORGANIZATION)


def require_ws_permission(permission: str):
    """Convenience helper enforcing a Workspace-scoped permission."""
    return require_permission(permission, scope=Scope.WORKSPACE)


# ── Role Assignment Pure Policy Helpers ────────────────────────────────────────
VALID_ORG_ROLES: frozenset[str] = frozenset({"owner", "admin", "analyst"})
VALID_WS_ROLES: frozenset[str] = frozenset({"lead", "operator", "viewer"})


def can_assign_org_role(caller_role: str, target_role: str) -> bool:
    """
    Pure policy helper determining whether caller_role may assign target_role in an Organization.
    Enforces that Admins cannot promote anyone to Owner or modify Owner assignments.
    Unknown roles fail closed (False).
    """
    if caller_role not in VALID_ORG_ROLES or target_role not in VALID_ORG_ROLES:
        return False
    if caller_role == "owner":
        return True  # Owner can assign owner, admin, analyst
    if caller_role == "admin":
        return target_role in {"admin", "analyst"}  # Admin cannot assign owner
    return False  # Analyst cannot assign any role


def can_assign_ws_role(caller_role: str, target_role: str) -> bool:
    """
    Pure policy helper determining whether caller_role may assign target_role in a Workspace.
    Enforces that only Workspace Leads can manage workspace roles.
    Unknown roles fail closed (False).
    """
    if caller_role not in VALID_WS_ROLES or target_role not in VALID_WS_ROLES:
        return False
    if caller_role == "lead":
        return True  # Lead can assign lead, operator, viewer
    return False  # Operators and viewers cannot assign roles


def can_modify_member_role(caller_user_id: int, target_user_id: int) -> bool:
    """
    Pure policy helper preventing self-modification of membership roles.
    Prevents accidental self-demotion lockout or self-privilege escalation.
    """
    if not isinstance(caller_user_id, int) or not isinstance(target_user_id, int):
        return False
    if caller_user_id <= 0 or target_user_id <= 0:
        return False
    return caller_user_id != target_user_id


# ── Canonical ORM Class Mapping to Ownership Models ───────────────────────────
_MODEL_OWNERSHIP_MAP: dict[type, OwnershipModel] = {
    # Organization-Only Resources
    models.Organization: OwnershipModel.ORGANIZATION_ONLY,
    models.OrganizationMembership: OwnershipModel.ORGANIZATION_ONLY,
    models.VaultCredential: OwnershipModel.ORGANIZATION_ONLY,
    models.AutomationRule: OwnershipModel.ORGANIZATION_ONLY,

    # Workspace-Only Resources
    models.Workspace: OwnershipModel.WORKSPACE_ONLY,
    models.WorkspaceMembership: OwnershipModel.WORKSPACE_ONLY,
    models.ScanResult: OwnershipModel.WORKSPACE_ONLY,
    models.TargetProfile: OwnershipModel.WORKSPACE_ONLY,
    models.FindingMemory: OwnershipModel.WORKSPACE_ONLY,
    models.TestLedger: OwnershipModel.WORKSPACE_ONLY,
    models.Mission: OwnershipModel.WORKSPACE_ONLY,
    models.Loot: OwnershipModel.WORKSPACE_ONLY,
    models.Alert: OwnershipModel.WORKSPACE_ONLY,

    # Dual-Scoped Resources (Strict Workspace Isolation)
    models.Incident: OwnershipModel.INCIDENT_DUAL_SCOPED,

    # Organization-Parented with Optional Workspace Attribution (Audit Visibility)
    models.AuditLog: OwnershipModel.AUDIT_LOG_SCOPED,
}

# Dynamically register additional models if present in models.py
for _opt_model_name, _opt_policy in [
    ("Artifact", OwnershipModel.WORKSPACE_ONLY),
    ("C2Session", OwnershipModel.WORKSPACE_ONLY),
    ("DetectionRule", OwnershipModel.WORKSPACE_ONLY),
    ("ForensicArtifact", OwnershipModel.WORKSPACE_ONLY),
    ("ToolCommand", OwnershipModel.WORKSPACE_ONLY),
    ("TerminalSession", OwnershipModel.WORKSPACE_ONLY),
]:
    _cls = getattr(models, _opt_model_name, None)
    if _cls is not None:
        _MODEL_OWNERSHIP_MAP[_cls] = _opt_policy

MODEL_OWNERSHIP_REGISTRY: Mapping[type, OwnershipModel] = MappingProxyType(_MODEL_OWNERSHIP_MAP)


def verify_resource_ownership(
    resource: Any,
    ctx: TenantContext,
) -> None:
    """
    Defense-in-depth resource ownership verification.
    Primary isolation MUST be enforced via tenant-filtered SQL queries.
    Validates that the ORM entity belongs to the verified TenantContext.
    Fails closed (HTTP 401, 403, 404, or 500) upon any discrepancy.

    IMPORTANT: This helper validates tenant entity ownership only and is NEVER
    a substitute for RBAC permission authorization. The endpoint caller must
    separately pass the appropriate permission dependency (e.g. require_org_permission(Permission.ORG_AUDIT_READ)).
    """
    ctx.validate()  # 401 Unauthorized if expired

    if resource is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    res_class = type(resource)
    policy = MODEL_OWNERSHIP_REGISTRY.get(res_class)
    if policy is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"CONFIGURATION_ERROR: Unregistered resource model '{res_class.__name__}' in ownership policy",
        )

    # ── Policy: Organization-Only ──────────────────────────────────────────────
    if policy == OwnershipModel.ORGANIZATION_ONLY:
        if not ctx.is_organization_scoped or not ctx.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="TENANT_SCOPE_REQUIRED: Active organization context required",
            )
        res_org_id = (
            getattr(resource, "id", None)
            if res_class is models.Organization
            else getattr(resource, "organization_id", None)
        )
        if not res_org_id or not isinstance(res_org_id, str):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="INVALID_RESOURCE_OWNERSHIP: Missing or invalid organization identifier",
            )
        if res_org_id != ctx.organization_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    # ── Policy: Workspace-Only ─────────────────────────────────────────────────
    elif policy == OwnershipModel.WORKSPACE_ONLY:
        if not ctx.is_workspace_scoped or not ctx.workspace_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="TENANT_SCOPE_REQUIRED: Active workspace context required",
            )
        res_ws_id = (
            getattr(resource, "id", None)
            if res_class is models.Workspace
            else getattr(resource, "workspace_id", None)
        )
        if not res_ws_id or not isinstance(res_ws_id, str):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="INVALID_RESOURCE_OWNERSHIP: Missing or invalid workspace identifier",
            )
        if res_ws_id != ctx.workspace_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    # ── Policy: Incident Dual-Scoped ───────────────────────────────────────────
    elif policy == OwnershipModel.INCIDENT_DUAL_SCOPED:
        res_org_id = getattr(resource, "organization_id", None)
        res_ws_id = getattr(resource, "workspace_id", None)

        if not res_org_id or not isinstance(res_org_id, str):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="INVALID_RESOURCE_OWNERSHIP: Missing organization identifier on dual-scoped resource",
            )

        if ctx.is_workspace_scoped:
            if res_ws_id is None:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")
            if res_ws_id != ctx.workspace_id or res_org_id != ctx.organization_id:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")
        else:
            if res_ws_id is not None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="TENANT_SCOPE_REQUIRED: Workspace context required for workspace incident",
                )
            if res_org_id != ctx.organization_id:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    # ── Policy: AuditLog Scoped (Org-Parented Audit Log; Org Context Only in Phase 3B.2.2) ──
    elif policy == OwnershipModel.AUDIT_LOG_SCOPED:
        if ctx.is_workspace_scoped:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="TENANT_SCOPE_REQUIRED: Workspace-scoped audit access is not supported in Phase 3B.2.2; active organization-only context required",
            )

        if not ctx.is_organization_scoped or not ctx.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="TENANT_SCOPE_REQUIRED: Active organization context required",
            )

        res_org_id = getattr(resource, "organization_id", None)
        if not res_org_id or not isinstance(res_org_id, str):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="INVALID_RESOURCE_OWNERSHIP: Missing organization identifier on audit log",
            )

        if res_org_id != ctx.organization_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Resource not found")

    else:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="CONFIGURATION_ERROR: Unhandled ownership policy",
        )


# ── Structured Audit Denial Logging ────────────────────────────────────────────
def log_rbac_denial(
    db: Optional[Session],
    ctx: Optional[TenantContext],
    permission: str,
    target_resource_type: Optional[str] = None,
    target_resource_id: Optional[str] = None,
) -> None:
    """
    Record a structured RBAC denial event to models.AuditLog.
    Populates organization_id and workspace_id ONLY from verified, valid TenantContext.
    Uses nested transaction (savepoint) when available so pending changes are not
    prematurely committed, and rolls back on failure so the session remains usable.
    Best-effort execution ensures audit database errors NEVER mask authorization decisions.
    """
    if db is None or not hasattr(db, "add") or not callable(getattr(db, "add", None)):
        return

    try:
        is_valid = bool(ctx and getattr(ctx, "is_valid", False))
        user_id = str(ctx.user_id) if (ctx and getattr(ctx, "user_id", None) is not None) else "anonymous"
        org_id = ctx.organization_id if is_valid else None
        ws_id = ctx.workspace_id if is_valid else None
        org_role = getattr(ctx, "organization_role", None) if is_valid else None
        ws_role = getattr(ctx, "workspace_role", None) if is_valid else None

        entry = models.AuditLog(
            username=f"user:{user_id}",
            action=f"rbac:denied:{permission}",
            target=target_resource_id or permission,
            command=f"perm={permission};org_role={org_role};ws_role={ws_role}",
            organization_id=org_id,
            workspace_id=ws_id,
            status="failure",
        )

        # Safe transaction strategy:
        # Use savepoint (begin_nested) if available to avoid committing unrelated
        # pending application changes on the shared session.
        if hasattr(db, "begin_nested") and callable(getattr(db, "begin_nested", None)):
            sp = db.begin_nested()
            try:
                db.add(entry)
                if hasattr(sp, "commit") and callable(getattr(sp, "commit", None)):
                    sp.commit()
            except Exception as nested_exc:
                try:
                    if hasattr(sp, "rollback") and callable(getattr(sp, "rollback", None)):
                        sp.rollback()
                except Exception:
                    pass
                raise nested_exc
        else:
            try:
                db.add(entry)
                if hasattr(db, "commit") and callable(getattr(db, "commit", None)):
                    db.commit()
            except Exception as commit_exc:
                try:
                    if hasattr(db, "rollback") and callable(getattr(db, "rollback", None)):
                        db.rollback()
                except Exception:
                    pass
                raise commit_exc

    except Exception as exc:
        logger.error(
            "RBAC audit denial logging failed for user=%s perm=%s: %s",
            getattr(ctx, "user_id", "unknown") if ctx else "none",
            permission,
            str(exc),
            exc_info=True,
        )
