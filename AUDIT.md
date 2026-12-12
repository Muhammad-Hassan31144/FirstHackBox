# Reference audit

Structural review of 438 entries. No commands executed. Legacy syntax flagged in UI; cross-category duplicates retained for stable bookmarks. Full semantic verification remains pending.

## Exact command repetitions

- win-aware-004 / lin-aware-004
- win-net-004 / lin-net-004
- lin-privesc-006 / lin-enum-023
- lin-enum-005 / lin-enum-024
- lin-persist-005 / lin-persist-010
- lin-defevade-003 / lin-defevade-012
- lin-privesc-006 / v2-linux-awareness-system-inspection-0
- lin-enum-027 / v2-linux-awareness-system-inspection-1
- lin-enum-017 / v2-linux-awareness-system-inspection-3
- lin-enum-016 / v2-linux-awareness-system-inspection-7
- win-enum-002 / v2-windows-enumeration-local-inventory-0
- win-enum-003 / v2-windows-enumeration-local-inventory-1
- lin-net-012 / v2-network-network-network-diagnostics-0
- lin-net-013 / v2-network-network-network-diagnostics-1
- lin-enum-022 / v2-containers-enumeration-container-inventory-0
- win-enum-017 / documented-get-adcomputer

## Legacy compatibility flags

- win-aware-003: Modern CIM replacement for Get-WmiObject.
- win-enum-004: Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.
- win-enum-006: Legacy inventory method: Win32_Product can trigger MSI consistency checks and repairs. Prefer installed-app inventory via supported management interfaces.
- win-privesc-002: Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.
- win-privesc-004: Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.
- win-persist-003: Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.
- win-lateral-005: Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.
- win-enum-018: Legacy inventory method: Win32_Product can trigger MSI consistency checks and repairs. Prefer installed-app inventory via supported management interfaces.
- win-enum-022: Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.
- win-enum-024: Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.
- win-privesc-014: Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.
- win-net-013: Legacy syntax: WMIC is deprecated and may be absent; Get-WmiObject is Windows PowerShell only.
