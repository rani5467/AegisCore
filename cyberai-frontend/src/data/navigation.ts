import { Permission, PermissionKey } from '../utils/permissions';

export type NavGroupId =
  | 'command'
  | 'offensive'
  | 'specialized'
  | 'postex'
  | 'defensive'
  | 'automation';

export interface NavGroupMeta {
  id: NavGroupId;
  label: string;
}

export interface NavItemDef {
  id: string;
  group: NavGroupId;
  label: string;
  description?: string;
  keywords?: string[];
  action?: 'report';
  permissions?: PermissionKey[];
  allowWithoutContext?: boolean;
  toneClass?: string;
}

export const NAV_GROUPS: NavGroupMeta[] = [
  { id: 'command', label: 'Command Center' },
  { id: 'offensive', label: 'Offensive Ops' },
  { id: 'specialized', label: 'Cloud, API & Advanced' },
  { id: 'postex', label: 'Post-Exploitation' },
  { id: 'defensive', label: 'Defense & SOC' },
  { id: 'automation', label: 'Intel, Workflows & Reports' },
];

export const NAV_ITEMS: NavItemDef[] = [
  // Command Center
  { id: 'soc', group: 'command', label: 'Enterprise Overview', description: 'Live tenant posture, quick actions, and telemetry summary', allowWithoutContext: true },
  { id: 'dashboard', group: 'command', label: 'Mission Briefing', description: 'Active mission status, targets, and telemetry', permissions: [Permission.ORG_READ, Permission.WS_READ, Permission.NEXUS_MISSION_READ] },

  // Offensive Ops
  { id: 'recon', group: 'offensive', label: 'Agentic Recon', description: 'Autonomous network and service discovery', permissions: [Permission.SCAN_LAUNCH_ACTIVE, Permission.SCAN_LAUNCH_PASSIVE], toneClass: 'text-red-400' },
  { id: 'web', group: 'offensive', label: 'Web Attacks', description: 'SQLi, XSS, SSRF, and directory brute-forcing', permissions: [Permission.RED_EXPLOIT_EXECUTE], toneClass: 'text-red-400' },
  { id: 'toolkit', group: 'offensive', label: 'Tool Library', description: 'Inspect 50+ integrated security binaries & tool status', permissions: [Permission.SCAN_READ, Permission.EXECGATE_TIER1_RUN], toneClass: 'text-red-400' },
  { id: 'terminal', group: 'offensive', label: 'Kali Console', description: 'Gate-controlled command terminal', permissions: [Permission.EXECGATE_TERMINAL], toneClass: 'text-red-500' },
  { id: 'exploit', group: 'offensive', label: 'Exploit DB', description: 'Search local SearchSploit & CVE exploit references', permissions: [Permission.RED_EXPLOIT_EXECUTE, Permission.SCAN_READ], toneClass: 'text-red-500' },
  { id: 'payload', group: 'offensive', label: 'Exploit Forge', description: 'Generate reverse shell & encoded payloads', permissions: [Permission.RED_PAYLOAD_GENERATE], toneClass: 'text-red-400' },
  { id: 'ghidra', group: 'offensive', label: 'Ghidra RE Lab', description: 'Binary disassembly, decompilation, and symbol analysis', permissions: [Permission.FORENSICS_ANALYZE, Permission.EXECGATE_TIER2_RUN], toneClass: 'text-red-400' },
  { id: 'ctf', group: 'offensive', label: 'Capture Loot', description: 'Captured credentials, artifacts, and flags', permissions: [Permission.RED_LOOT_READ], toneClass: 'text-red-500' },
  { id: 'bugbounty', group: 'offensive', label: 'Bug Bounty', description: 'Scoped web/API bounty workflow runner', permissions: [Permission.SCAN_LAUNCH_ACTIVE], toneClass: 'text-red-400' },
  { id: 'ctf-workflow', group: 'offensive', label: 'CTF Workflow', description: 'Challenge solver & guided exploitation loop', permissions: [Permission.RED_EXPLOIT_EXECUTE], toneClass: 'text-red-400' },
  { id: 'decision-engine', group: 'offensive', label: 'AI Decision Engine', description: 'Target profiling and optimal tool selection', permissions: [Permission.NEXUS_MISSION_PLAN], toneClass: 'text-purple-400' },
  { id: 'attackgraph', group: 'offensive', label: 'Attack Chain Graph', description: 'Interactive node/edge attack path visualization', permissions: [Permission.INCIDENT_READ, Permission.SCAN_READ], toneClass: 'text-red-400' },
  { id: 'process-manager', group: 'offensive', label: 'Process Manager', description: 'Monitor & terminate active background tasks', permissions: [Permission.EXECGATE_TIER2_RUN], toneClass: 'text-emerald-400' },
  { id: 'strix-tools', group: 'offensive', label: 'Strix Tools', description: 'Extended Strix offensive verification tools', permissions: [Permission.RED_EXPLOIT_EXECUTE], toneClass: 'text-cyan-400' },

  // Specialized & Cloud
  { id: 'cloud-security', group: 'specialized', label: 'Cloud Security', description: 'AWS, Azure & GCP posture checks', permissions: [Permission.SCAN_LAUNCH_PASSIVE, Permission.SCAN_LAUNCH_ACTIVE], toneClass: 'text-sky-400' },
  { id: 'api-security', group: 'specialized', label: 'API Security', description: 'REST/GraphQL auth & schema fuzzing', permissions: [Permission.SCAN_LAUNCH_ACTIVE], toneClass: 'text-blue-400' },
  { id: 'osint', group: 'specialized', label: 'OSINT Suite', description: 'Domain, DNS, and surface reconnaissance', permissions: [Permission.SCAN_LAUNCH_PASSIVE], toneClass: 'text-emerald-400' },
  { id: 'file-upload', group: 'specialized', label: 'Upload Testing', description: 'File upload bypass & MIME validation scanner', permissions: [Permission.RED_EXPLOIT_EXECUTE], toneClass: 'text-amber-400' },
  { id: 'ad-security', group: 'specialized', label: 'AD / Kerberos', description: 'AS-REP Roasting, Kerberoasting, and BloodHound plans', permissions: [Permission.RED_EXPLOIT_EXECUTE], toneClass: 'text-orange-400' },
  { id: 'container-security', group: 'specialized', label: 'Container / K8s', description: 'Docker escape audit & image hygiene', permissions: [Permission.SCAN_LAUNCH_ACTIVE], toneClass: 'text-cyan-400' },
  { id: 'wireless-iot', group: 'specialized', label: 'Wireless / IoT', description: 'RF, BLE, and embedded firmware surface tools', permissions: [Permission.SCAN_LAUNCH_ACTIVE], toneClass: 'text-emerald-400' },
  { id: 'final-integration', group: 'specialized', label: 'Final Integration', description: 'Multi-phase orchestrator & role assessment runner', permissions: [Permission.NEXUS_MISSION_PLAN], toneClass: 'text-purple-400' },

  // Post-Exploitation
  { id: 'linux-pe', group: 'postex', label: 'Linux PE', description: 'SUID, capabilities, and privilege escalation checks', permissions: [Permission.EXECGATE_TIER3_RUN], toneClass: 'text-red-400' },
  { id: 'windows-pe', group: 'postex', label: 'Windows PE', description: 'Windows service, token, and registry audit checks', permissions: [Permission.EXECGATE_TIER3_RUN], toneClass: 'text-blue-400' },
  { id: 'pivoting', group: 'postex', label: 'Pivoting', description: 'Tunnel, SOCKS proxy, and lateral movement playbooks', permissions: [Permission.RED_C2_CONTROL], toneClass: 'text-cyan-400' },

  // Defense & SOC
  { id: 'soc-dashboard', group: 'defensive', label: 'SOC Dashboard', description: '24h/7d alert volume, severity split & incident triage', permissions: [Permission.ORG_READ, Permission.WS_READ], toneClass: 'text-blue-400' },
  { id: 'siem', group: 'defensive', label: 'Live SIEM', description: 'Real-time log stream and anomaly detection', permissions: [Permission.ORG_AUDIT_READ, Permission.INCIDENT_READ], toneClass: 'text-blue-400' },
  { id: 'alerts', group: 'defensive', label: 'Alert Queue', description: 'Prioritized workspace security alert triage', permissions: [Permission.INCIDENT_READ, Permission.ORG_READ], toneClass: 'text-orange-400' },
  { id: 'incidents', group: 'defensive', label: 'Incidents', description: 'Incident lifecycle tracking & case notes', permissions: [Permission.INCIDENT_READ, Permission.ORG_READ], toneClass: 'text-cyan-400' },
  { id: 'defense', group: 'defensive', label: 'Active Defense', description: 'Firewall rules, blocklist & containment actions', permissions: [Permission.INCIDENT_CONTAINMENT], toneClass: 'text-blue-500' },
  { id: 'ir', group: 'defensive', label: 'Incident Response', description: 'Playbook execution & Suricata rule generation', permissions: [Permission.INCIDENT_READ, Permission.FORENSICS_ANALYZE], toneClass: 'text-cyan-400' },
  { id: 'rules', group: 'defensive', label: 'Sovereignty', description: 'Organization policy & SOC automation rules', permissions: [Permission.AUTOMATION_RULE_READ], toneClass: 'text-blue-400' },
  { id: 'attack-graph', group: 'defensive', label: 'ATT&CK Navigator', description: 'MITRE ATT&CK matrix technique coverage', permissions: [Permission.INCIDENT_READ, Permission.SCAN_READ], toneClass: 'text-blue-400' },
  { id: 'metrics', group: 'defensive', label: 'SOC Metrics', description: 'MTTR, MTTD & analyst response KPIs', permissions: [Permission.ORG_READ, Permission.WS_READ], toneClass: 'text-blue-400' },

  // Intel, Workflows & Reports
  { id: 'learning', group: 'automation', label: 'Agent Memory', description: 'NEXUS vector memory & learned patterns', permissions: [Permission.NEXUS_MEMORY_READ], toneClass: 'text-purple-400' },
  { id: 'threat', group: 'automation', label: 'Threat Intel', description: 'NVD CVE feed, CIRCL hash & IOC lookups', permissions: [Permission.SCAN_READ, Permission.INCIDENT_READ], toneClass: 'text-purple-400' },
  { id: 'network', group: 'automation', label: 'Network Map', description: 'Workspace host topology & asset whitelist', permissions: [Permission.WS_READ, Permission.SCAN_READ], toneClass: 'text-purple-400' },
  { id: 'forensic', group: 'automation', label: 'Forensic Lab', description: 'PCAP, artifact inspection, and timeline checks', permissions: [Permission.FORENSICS_ANALYZE], toneClass: 'text-purple-400' },
  { id: 'automation', group: 'automation', label: 'Automation Engine', description: 'Run multi-step security workflows & schedules', keywords: ['workflow', 'schedule', 'cron'], permissions: [Permission.AUTOMATION_RULE_READ], toneClass: 'text-cyan-400' },
  { id: 'vuln-aggregator', group: 'automation', label: 'Vuln Aggregator', description: 'Parse & normalize Nmap, Nuclei & Nikto findings', keywords: ['normalize', 'aggregate', 'cvss'], permissions: [Permission.VULN_TRIAGE, Permission.SCAN_READ], toneClass: 'text-amber-400' },
  { id: 'report-generator', group: 'automation', label: 'Report Center', description: 'Generate & download MD/JSON/HTML assessment reports', keywords: ['export', 'evidence', 'markdown'], permissions: [Permission.VULN_EXPORT], toneClass: 'text-purple-400' },
  { id: 'report', group: 'automation', label: 'Generate Intel', description: 'Quick AI-assisted report modal from session history', action: 'report', permissions: [Permission.VULN_EXPORT], toneClass: 'text-purple-400' },
];
