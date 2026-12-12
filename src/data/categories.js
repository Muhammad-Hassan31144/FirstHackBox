export const CATEGORIES = {
  awareness: {
    name: "Situational Awareness",
    icon: "🔍",
    description: "System info, user context, OS details"
  },
  enumeration: {
    name: "Enumeration",
    icon: "📋",
    description: "Users, groups, shares, services"
  },
  network: {
    name: "Network Discovery",
    icon: "🌐",
    description: "Network config, connections, shares"
  },
  credentials: {
    name: "Credential Hunting",
    icon: "🔐",
    description: "Password files, credentials, keys"
  },
  privesc: {
    name: "Privilege Escalation",
    icon: "⬆️",
    description: "SUID, sudo, weak permissions"
  },
  persistence: {
    name: "Persistence",
    icon: "💾",
    description: "Autoruns, services, cron jobs"
  },
  lateral: {
    name: "Lateral Movement",
    icon: "↔️",
    description: "Pass-the-hash, sessions, shares"
  },
  defevade: {
    name: "Defense Evasion",
    icon: "🛡️",
    description: "AV bypass, log cleanup, obfuscation"
  },
  exfiltration: {
    name: "Data Exfiltration",
    icon: "📤",
    description: "File transfer, encoding, covert channels"
  }
};

export const SUBCATEGORIES = {
  windows: ["cmd", "powershell", "wmi", "registry"],
  linux: ["bash"]
};

export const SUBCATEGORY_LABELS = {
  cmd: "CMD",
  powershell: "PowerShell",
  wmi: "WMI",
  registry: "Registry",
  bash: "Bash"
};

Object.assign(CATEGORIES, {
  "access-controls": {
    "name": "Access Controls",
    "icon": "",
    "description": "Access Controls reference commands"
  },
  "scheduled-tasks": {
    "name": "Scheduled Tasks",
    "icon": "",
    "description": "Scheduled Tasks reference commands"
  },
  "security-controls": {
    "name": "Security Controls",
    "icon": "",
    "description": "Security Controls reference commands"
  },
  "capabilities": {
    "name": "Capabilities",
    "icon": "",
    "description": "Capabilities reference commands"
  },
  "namespaces": {
    "name": "Namespaces",
    "icon": "",
    "description": "Namespaces reference commands"
  },
  "ad-cs": {
    "name": "AD CS",
    "icon": "",
    "description": "AD CS reference commands"
  },
  "dns": {
    "name": "DNS",
    "icon": "",
    "description": "DNS reference commands"
  },
  "traffic-analysis": {
    "name": "Traffic Analysis",
    "icon": "",
    "description": "Traffic Analysis reference commands"
  },
  "session-management": {
    "name": "Session Management",
    "icon": "",
    "description": "Session Management reference commands"
  },
  "tls": {
    "name": "TLS",
    "icon": "",
    "description": "TLS reference commands"
  },
  "input-validation": {
    "name": "Input Validation",
    "icon": "",
    "description": "Input Validation reference commands"
  },
  "iam": {
    "name": "IAM",
    "icon": "",
    "description": "IAM reference commands"
  },
  "storage-security": {
    "name": "Storage Security",
    "icon": "",
    "description": "Storage Security reference commands"
  },
  "rbac": {
    "name": "RBAC",
    "icon": "",
    "description": "RBAC reference commands"
  },
  "key-vault": {
    "name": "Key Vault",
    "icon": "",
    "description": "Key Vault reference commands"
  },
  "organization-policies": {
    "name": "Organization Policies",
    "icon": "",
    "description": "Organization Policies reference commands"
  },
  "logging": {
    "name": "Logging",
    "icon": "",
    "description": "Logging reference commands"
  },
  "container-escape-assessment": {
    "name": "Container Escape Assessment",
    "icon": "",
    "description": "Container Escape Assessment reference commands"
  },
  "isolation": {
    "name": "Isolation",
    "icon": "",
    "description": "Isolation reference commands"
  },
  "runtime-security": {
    "name": "Runtime Security",
    "icon": "",
    "description": "Runtime Security reference commands"
  },
  "kubernetes-rbac": {
    "name": "Kubernetes RBAC",
    "icon": "",
    "description": "Kubernetes RBAC reference commands"
  },
  "permissions": {
    "name": "Permissions",
    "icon": "",
    "description": "Permissions reference commands"
  },
  "configuration": {
    "name": "Configuration",
    "icon": "",
    "description": "Configuration reference commands"
  },
  "auditing": {
    "name": "Auditing",
    "icon": "",
    "description": "Auditing reference commands"
  },
  "integrity": {
    "name": "Integrity",
    "icon": "",
    "description": "Integrity reference commands"
  },
  "certificates": {
    "name": "Certificates",
    "icon": "",
    "description": "Certificates reference commands"
  },
  "hashing": {
    "name": "Hashing",
    "icon": "",
    "description": "Hashing reference commands"
  },
  "event-logs": {
    "name": "Event Logs",
    "icon": "",
    "description": "Event Logs reference commands"
  },
  "timeline-analysis": {
    "name": "Timeline Analysis",
    "icon": "",
    "description": "Timeline Analysis reference commands"
  },
  "processes": {
    "name": "Processes",
    "icon": "",
    "description": "Processes reference commands"
  },
  "powershell": {
    "name": "PowerShell",
    "icon": "",
    "description": "PowerShell reference commands"
  },
  "bash": {
    "name": "Bash",
    "icon": "",
    "description": "Bash reference commands"
  },
  "text-processing": {
    "name": "Text Processing",
    "icon": "",
    "description": "Text Processing reference commands"
  }
});
