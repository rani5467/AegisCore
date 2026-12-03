export interface UserInfo {
  id?: number;
  username: string;
  role: string;
  plan: string;
  email?: string;
  default_org_id?: string | null;
  default_ws_id?: string | null;
  isDemo?: boolean;
}

export interface OrganizationMembershipInfo {
  id: string;
  slug: string;
  name: string;
  plan: string;
  status: string;
  role: 'owner' | 'admin' | 'analyst' | string;
}

export interface WorkspaceMembershipInfo {
  id: string;
  organization_id: string;
  slug: string;
  name: string;
  environment: string;
  role: 'lead' | 'operator' | 'viewer' | string;
}

export interface ActiveTenantContext {
  organization_id: string | null;
  workspace_id: string | null;
  organization_role: string | null;
  workspace_role: string | null;
  scope: 'workspace' | 'organization' | string;
  org_permissions: string[];
  ws_permissions: string[];
  effective_permissions: string[];
}

export interface AuthContextResponse {
  user: UserInfo;
  organizations: OrganizationMembershipInfo[];
  workspaces: WorkspaceMembershipInfo[];
  active_context: ActiveTenantContext | null;
  tenant_selection_required: boolean;
}

export interface TenantSelectors {
  orgId: string | null;
  wsId: string | null;
}
