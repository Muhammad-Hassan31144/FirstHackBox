export const consolidated = [
  {
    "id": "pack01-ad-get-aduser-filter",
    "os": "ad",
    "category": "enumeration",
    "subcategory": "powershell",
    "command": "Get-ADUser -Filter *",
    "title": "Directory user inventory",
    "description": "List user objects.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-aduser",
    "notes": "Requires RSAT ActiveDirectory module and access to the authorized directory.",
    "tools": [
      "Get-ADUser"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-ad-get-adrootdse",
    "os": "ad",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-ADRootDSE",
    "title": "Directory server capabilities",
    "description": "Inspect naming contexts and server capabilities.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adrootdse",
    "notes": "Requires RSAT ActiveDirectory module and access to the authorized directory.",
    "tools": [
      "Get-ADRootDSE"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-ad-get-adoptionalfeature-identity-recycle-bin-feature",
    "os": "ad",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-ADOptionalFeature -Identity \"Recycle Bin Feature\"",
    "title": "Recycle Bin configuration",
    "description": "Inspect the directory Recycle Bin feature.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adoptionalfeature",
    "notes": "Requires RSAT ActiveDirectory module and access to the authorized directory.",
    "tools": [
      "Get-ADOptionalFeature"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-lsblk-b",
    "os": "linux",
    "category": "awareness",
    "subcategory": "bash",
    "command": "lsblk -b",
    "title": "Block device sizes in bytes",
    "description": "Display device sizes without human-readable scaling.",
    "source": "https://man7.org/linux/man-pages/man8/lsblk.8.html",
    "notes": "Requires util-linux; available columns depend on version.",
    "tools": [
      "lsblk"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-lsblk-d",
    "os": "linux",
    "category": "awareness",
    "subcategory": "bash",
    "command": "lsblk -d",
    "title": "Top-level block devices",
    "description": "Omit dependent devices.",
    "source": "https://man7.org/linux/man-pages/man8/lsblk.8.html",
    "notes": "Requires util-linux; available columns depend on version.",
    "tools": [
      "lsblk"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-findmnt-fstab",
    "os": "linux",
    "category": "awareness",
    "subcategory": "bash",
    "command": "findmnt --fstab",
    "title": "Configured filesystems",
    "description": "Inspect filesystem table entries.",
    "source": "https://man7.org/linux/man-pages/man8/findmnt.8.html",
    "notes": "Requires util-linux.",
    "tools": [
      "findmnt"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-findmnt-target",
    "os": "linux",
    "category": "awareness",
    "subcategory": "bash",
    "command": "findmnt --target /",
    "title": "Root filesystem mount",
    "description": "Find the mount containing the root path.",
    "source": "https://man7.org/linux/man-pages/man8/findmnt.8.html",
    "notes": "Requires util-linux.",
    "tools": [
      "findmnt"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-free-w",
    "os": "linux",
    "category": "awareness",
    "subcategory": "bash",
    "command": "free -w",
    "title": "Wide memory overview",
    "description": "Separate buffers and cache in the output.",
    "source": "https://man7.org/linux/man-pages/man1/free.1.html",
    "notes": "Requires procps; available memory differs from unused memory.",
    "tools": [
      "free"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-free-m",
    "os": "linux",
    "category": "awareness",
    "subcategory": "bash",
    "command": "free -m",
    "title": "Memory in MiB",
    "description": "Report memory values in mebibytes.",
    "source": "https://man7.org/linux/man-pages/man1/free.1.html",
    "notes": "Requires procps; available memory differs from unused memory.",
    "tools": [
      "free"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-vmstat-1-5",
    "os": "linux",
    "category": "awareness",
    "subcategory": "bash",
    "command": "vmstat 1 5",
    "title": "Five resource samples",
    "description": "Collect five reports at one-second intervals.",
    "source": "https://man7.org/linux/man-pages/man8/vmstat.8.html",
    "notes": "Requires procps; first activity sample generally averages since boot.",
    "tools": [
      "vmstat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-vmstat-s",
    "os": "linux",
    "category": "awareness",
    "subcategory": "bash",
    "command": "vmstat -s",
    "title": "Memory and event counters",
    "description": "Inspect cumulative counters and memory statistics.",
    "source": "https://man7.org/linux/man-pages/man8/vmstat.8.html",
    "notes": "Requires procps; first activity sample generally averages since boot.",
    "tools": [
      "vmstat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-vmstat-d",
    "os": "linux",
    "category": "awareness",
    "subcategory": "bash",
    "command": "vmstat -d",
    "title": "Disk activity counters",
    "description": "Inspect block-device activity statistics.",
    "source": "https://man7.org/linux/man-pages/man8/vmstat.8.html",
    "notes": "Requires procps; first activity sample generally averages since boot.",
    "tools": [
      "vmstat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-stat-etc-hosts",
    "os": "linux",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "stat /etc/hosts",
    "title": "Hosts file metadata",
    "description": "Inspect timestamps, size and ownership.",
    "source": "https://man7.org/linux/man-pages/man1/stat.1.html",
    "notes": "Requires GNU coreutils; paths must exist.",
    "tools": [
      "stat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-stat-f",
    "os": "linux",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "stat -f /",
    "title": "Root filesystem statistics",
    "description": "Inspect filesystem-level capacity and type information.",
    "source": "https://man7.org/linux/man-pages/man1/stat.1.html",
    "notes": "Requires GNU coreutils; paths must exist.",
    "tools": [
      "stat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-stat-c-a-u-g-n-etc-hosts",
    "os": "linux",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "stat -c '%a %U %G %n' /etc/hosts",
    "title": "File ownership and mode",
    "description": "Display octal permissions, owner, group and path.",
    "source": "https://man7.org/linux/man-pages/man1/stat.1.html",
    "notes": "Requires GNU coreutils; paths must exist.",
    "tools": [
      "stat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-getent-hosts-localhost",
    "os": "linux",
    "category": "network",
    "subcategory": "bash",
    "command": "getent hosts localhost",
    "title": "Localhost resolution",
    "description": "Resolve localhost through configured name services.",
    "source": "https://man7.org/linux/man-pages/man1/getent.1.html",
    "notes": "Requires glibc getent; results depend on NSS configuration.",
    "tools": [
      "getent"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-linux-getent-ahostsv4-localhost",
    "os": "linux",
    "category": "network",
    "subcategory": "bash",
    "command": "getent ahostsv4 localhost",
    "title": "IPv4 name resolution",
    "description": "Query IPv4 address records through NSS.",
    "source": "https://man7.org/linux/man-pages/man1/getent.1.html",
    "notes": "Requires glibc getent; results depend on NSS configuration.",
    "tools": [
      "getent"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-windows-get-disk",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-Disk",
    "title": "Disk inventory",
    "description": "Inspect disks visible to Windows.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/storage/get-disk",
    "notes": "Requires the Windows Storage module; access depends on provider and permissions.",
    "tools": [
      "Get-Disk"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-windows-get-partition",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-Partition",
    "title": "Partition inventory",
    "description": "Inspect partition objects.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/storage/get-partition",
    "notes": "Requires the Windows Storage module; access depends on provider and permissions.",
    "tools": [
      "Get-Partition"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-windows-get-physicaldisk",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-PhysicalDisk",
    "title": "Physical disk health",
    "description": "Inspect physical disks reported by storage providers.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/storage/get-physicaldisk",
    "notes": "Requires the Windows Storage module; access depends on provider and permissions.",
    "tools": [
      "Get-PhysicalDisk"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-windows-get-disk-number-0",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-Disk -Number 0",
    "title": "Disk zero details",
    "description": "Inspect the disk numbered zero.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/storage/get-disk",
    "notes": "Requires the Windows Storage module; access depends on provider and permissions.",
    "tools": [
      "Get-Disk"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-windows-get-volume-driveletter-c",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-Volume -DriveLetter C",
    "title": "System volume details",
    "description": "Inspect the volume assigned drive C.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/storage/get-volume",
    "notes": "Requires the Windows Storage module; access depends on provider and permissions.",
    "tools": [
      "Get-Volume"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack01-windows-get-dnsclient",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-DnsClient",
    "title": "DNS client settings",
    "description": "Inspect per-interface DNS client configuration.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/dnsclient/get-dnsclient",
    "notes": "Requires Windows DnsClient module.",
    "tools": [
      "Get-DnsClient"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "pack02-api-has",
    "os": "api",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "jq 'has(\"id\")' response.json",
    "title": "Check object field",
    "description": "Test whether an object contains id.",
    "source": "https://jqlang.org/manual/",
    "notes": "Requires a JSON object and jq.",
    "tools": [
      "jq"
    ],
    "tags": [
      "inspection",
      "jq"
    ]
  },
  {
    "id": "pack02-api-types",
    "os": "api",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "jq 'map(type)' response.json",
    "title": "Inspect array element types",
    "description": "Return the type of each array element.",
    "source": "https://jqlang.org/manual/",
    "notes": "Requires a JSON array.",
    "tools": [
      "jq"
    ],
    "tags": [
      "inspection",
      "jq"
    ]
  },
  {
    "id": "pack02-api-entries",
    "os": "api",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "jq 'to_entries' response.json",
    "title": "Inspect key-value entries",
    "description": "Convert an object into key-value records.",
    "source": "https://jqlang.org/manual/",
    "notes": "Requires a JSON object.",
    "tools": [
      "jq"
    ],
    "tags": [
      "inspection",
      "jq"
    ]
  },
  {
    "id": "pack02-api-map",
    "os": "api",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "jq 'map(.id)' response.json",
    "title": "Extract IDs from array",
    "description": "Project id fields into an array.",
    "source": "https://jqlang.org/manual/",
    "notes": "Requires an array of objects.",
    "tools": [
      "jq"
    ],
    "tags": [
      "inspection",
      "jq"
    ]
  },
  {
    "id": "pack02-api-string",
    "os": "api",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "jq 'tostring' response.json",
    "title": "Convert JSON to string",
    "description": "Represent input as a JSON string.",
    "source": "https://jqlang.org/manual/",
    "notes": "Requires jq.",
    "tools": [
      "jq"
    ],
    "tags": [
      "inspection",
      "jq"
    ]
  },
  {
    "id": "pack02-api-unsorted",
    "os": "api",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "jq 'keys_unsorted' response.json",
    "title": "Inspect unsorted keys",
    "description": "List object keys without sorting.",
    "source": "https://jqlang.org/manual/",
    "notes": "Requires a JSON object.",
    "tools": [
      "jq"
    ],
    "tags": [
      "inspection",
      "jq"
    ]
  },
  {
    "id": "pack02-network-all-routes",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ip route show table all",
    "title": "All routing tables",
    "description": "Inspect routes across tables.",
    "source": "https://man7.org/linux/man-pages/man8/ip-route.8.html",
    "notes": "Requires iproute2; output is namespace-specific.",
    "tools": [
      "ip"
    ],
    "tags": [
      "inspection",
      "ip"
    ]
  },
  {
    "id": "pack02-network-route-lookup",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ip route get 192.0.2.10",
    "title": "Destination route lookup",
    "description": "Inspect the selected path for a documentation address.",
    "source": "https://man7.org/linux/man-pages/man8/ip-route.8.html",
    "notes": "Replace address as needed; does not transmit a probe.",
    "tools": [
      "ip"
    ],
    "tags": [
      "inspection",
      "ip"
    ]
  },
  {
    "id": "pack02-network-local-routes",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ip route show table local",
    "title": "Local routing table",
    "description": "Inspect local and broadcast routes.",
    "source": "https://man7.org/linux/man-pages/man8/ip-route.8.html",
    "notes": "Requires iproute2.",
    "tools": [
      "ip"
    ],
    "tags": [
      "inspection",
      "ip"
    ]
  },
  {
    "id": "pack02-network-ipv6-routes",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ip -6 route show",
    "title": "IPv6 routing table",
    "description": "Inspect IPv6 routes.",
    "source": "https://man7.org/linux/man-pages/man8/ip-route.8.html",
    "notes": "Requires IPv6 support.",
    "tools": [
      "ip"
    ],
    "tags": [
      "inspection",
      "ip"
    ]
  },
  {
    "id": "pack02-network-links",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ip link show",
    "title": "Interface attributes",
    "description": "Inspect link state and addresses.",
    "source": "https://man7.org/linux/man-pages/man8/ip-link.8.html",
    "notes": "Requires iproute2.",
    "tools": [
      "ip"
    ],
    "tags": [
      "inspection",
      "ip"
    ]
  },
  {
    "id": "pack02-network-up-links",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ip link show up",
    "title": "Active interfaces",
    "description": "Limit output to running interfaces.",
    "source": "https://man7.org/linux/man-pages/man8/ip-link.8.html",
    "notes": "Requires iproute2.",
    "tools": [
      "ip"
    ],
    "tags": [
      "inspection",
      "ip"
    ]
  },
  {
    "id": "pack02-network-bridges",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ip link show type bridge",
    "title": "Bridge interfaces",
    "description": "List bridge devices.",
    "source": "https://man7.org/linux/man-pages/man8/ip-link.8.html",
    "notes": "Empty output is possible.",
    "tools": [
      "ip"
    ],
    "tags": [
      "inspection",
      "ip"
    ]
  },
  {
    "id": "pack02-network-vlans",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ip link show type vlan",
    "title": "VLAN interfaces",
    "description": "List VLAN devices.",
    "source": "https://man7.org/linux/man-pages/man8/ip-link.8.html",
    "notes": "Empty output is possible.",
    "tools": [
      "ip"
    ],
    "tags": [
      "inspection",
      "ip"
    ]
  },
  {
    "id": "pack02-network-tcp",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ss -tan",
    "title": "TCP socket inventory",
    "description": "Inspect TCP sockets numerically.",
    "source": "https://man7.org/linux/man-pages/man8/ss.8.html",
    "notes": "Local namespace only.",
    "tools": [
      "ss"
    ],
    "tags": [
      "inspection",
      "ss"
    ]
  },
  {
    "id": "pack02-network-udp",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ss -uan",
    "title": "UDP socket inventory",
    "description": "Inspect UDP sockets numerically.",
    "source": "https://man7.org/linux/man-pages/man8/ss.8.html",
    "notes": "Local namespace only.",
    "tools": [
      "ss"
    ],
    "tags": [
      "inspection",
      "ss"
    ]
  },
  {
    "id": "pack02-network-established",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ss -tn state established",
    "title": "Established TCP sockets",
    "description": "Filter TCP sockets by connection state.",
    "source": "https://man7.org/linux/man-pages/man8/ss.8.html",
    "notes": "Local namespace only.",
    "tools": [
      "ss"
    ],
    "tags": [
      "inspection",
      "ss"
    ]
  },
  {
    "id": "pack02-network-timers",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ss -to",
    "title": "TCP timers",
    "description": "Inspect timers on non-listening TCP sockets.",
    "source": "https://man7.org/linux/man-pages/man8/ss.8.html",
    "notes": "Local namespace only.",
    "tools": [
      "ss"
    ],
    "tags": [
      "inspection",
      "ss"
    ]
  },
  {
    "id": "pack02-network-unix",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ss -xa",
    "title": "Unix sockets",
    "description": "Inspect local Unix-domain sockets.",
    "source": "https://man7.org/linux/man-pages/man8/ss.8.html",
    "notes": "Local namespace only.",
    "tools": [
      "ss"
    ],
    "tags": [
      "inspection",
      "ss"
    ]
  },
  {
    "id": "pack02-network-listen",
    "os": "network",
    "category": "network",
    "subcategory": "bash",
    "command": "ss -tln",
    "title": "TCP listeners",
    "description": "Inspect listening TCP endpoints.",
    "source": "https://man7.org/linux/man-pages/man8/ss.8.html",
    "notes": "Local namespace only.",
    "tools": [
      "ss"
    ],
    "tags": [
      "inspection",
      "ss"
    ]
  },
  {
    "id": "pack02-web-headers",
    "os": "web",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "curl --dump-header - --output /dev/null https://example.com",
    "title": "Response headers from GET",
    "description": "Display headers while discarding body.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "Bash; sends a GET request.",
    "tools": [
      "curl"
    ],
    "tags": [
      "inspection",
      "curl"
    ]
  },
  {
    "id": "pack02-web-status",
    "os": "web",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "curl -sS -o /dev/null -w \"%{response_code}\\n\" https://example.com",
    "title": "HTTP status only",
    "description": "Print response status.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "HTTP error status is not automatically a curl failure.",
    "tools": [
      "curl"
    ],
    "tags": [
      "inspection",
      "curl"
    ]
  },
  {
    "id": "pack02-web-timing",
    "os": "web",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "curl -sS -o /dev/null -w \"%{time_namelookup} %{time_connect} %{time_appconnect}\\n\" https://example.com",
    "title": "Connection timing",
    "description": "Print DNS, connection and handshake timing in seconds.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "Values are cumulative from transfer start.",
    "tools": [
      "curl"
    ],
    "tags": [
      "inspection",
      "curl"
    ]
  },
  {
    "id": "pack02-web-version",
    "os": "web",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "curl -sS -o /dev/null -w \"%{http_version}\\n\" https://example.com",
    "title": "Negotiated HTTP version",
    "description": "Display HTTP version used.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "Requires curl with write-out support.",
    "tools": [
      "curl"
    ],
    "tags": [
      "inspection",
      "curl"
    ]
  },
  {
    "id": "pack02-web-redirect",
    "os": "web",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "curl -sS -o /dev/null -w \"%{redirect_url}\\n\" https://example.com",
    "title": "Redirect destination",
    "description": "Inspect redirect destination without following it.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "Empty if no redirect.",
    "tools": [
      "curl"
    ],
    "tags": [
      "inspection",
      "curl"
    ]
  },
  {
    "id": "pack02-web-etag",
    "os": "web",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "curl --etag-save etag.txt https://example.com",
    "title": "Save response ETag",
    "description": "Record server ETag for later comparison.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "curl 7.68+; writes a local file.",
    "tools": [
      "curl"
    ],
    "tags": [
      "inspection",
      "curl"
    ]
  },
  {
    "id": "pack03-aws-001",
    "os": "aws",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "aws ec2 describe-vpcs --output table",
    "title": "VPC table",
    "description": "Display VPC inventory in table format.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-vpcs.html",
    "notes": "AWS CLI with authorized EC2 read access; current region.",
    "tools": [
      "aws"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-aws-002",
    "os": "aws",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "aws ec2 describe-vpcs --max-items 10",
    "title": "Bounded VPC inventory",
    "description": "Return up to ten VPC records; pagination may be required.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-vpcs.html",
    "notes": "AWS CLI with authorized EC2 read access; current region.",
    "tools": [
      "aws"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-azure-003",
    "os": "azure",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "az vm list --show-details",
    "title": "VM status inventory",
    "description": "Include VM power state and address details.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/vm",
    "notes": "Azure CLI; authenticated subscription with read access. Replace MyResourceGroup where applicable.",
    "tools": [
      "az"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-azure-004",
    "os": "azure",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "az vm list -g MyResourceGroup",
    "title": "Resource group VMs",
    "description": "List VMs within the selected resource group.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/vm",
    "notes": "Azure CLI; authenticated subscription with read access. Replace MyResourceGroup where applicable.",
    "tools": [
      "az"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-azure-005",
    "os": "azure",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "az network vnet list -g MyResourceGroup",
    "title": "Resource group networks",
    "description": "List virtual networks in one resource group.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/network/vnet",
    "notes": "Azure CLI; authenticated subscription with read access. Replace MyResourceGroup where applicable.",
    "tools": [
      "az"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-azure-006",
    "os": "azure",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "az storage account list -g MyResourceGroup",
    "title": "Resource group storage",
    "description": "List storage accounts in one resource group.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/storage/account",
    "notes": "Azure CLI; authenticated subscription with read access. Replace MyResourceGroup where applicable.",
    "tools": [
      "az"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-gcp-007",
    "os": "gcp",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "gcloud compute networks list --uri",
    "title": "Network resource URIs",
    "description": "Display network resource identifiers.",
    "source": "https://docs.cloud.google.com/sdk/gcloud/reference/compute/networks/list",
    "notes": "Google Cloud CLI; use an authorized project and appropriate read permissions.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-gcp-008",
    "os": "gcp",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "gcloud compute instances list --uri",
    "title": "VM resource URIs",
    "description": "Display instance resource identifiers.",
    "source": "https://docs.cloud.google.com/sdk/gcloud/reference/compute/instances/list",
    "notes": "Google Cloud CLI; use an authorized project and appropriate read permissions.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-gcp-009",
    "os": "gcp",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "gcloud compute instances list --limit=10",
    "title": "Bounded VM inventory",
    "description": "Limit the number of instances returned.",
    "source": "https://docs.cloud.google.com/sdk/gcloud/reference/compute/instances/list",
    "notes": "Google Cloud CLI; use an authorized project and appropriate read permissions.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-gcp-010",
    "os": "gcp",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "gcloud logging logs list",
    "title": "Log inventory",
    "description": "List names of logs containing entries.",
    "source": "https://docs.cloud.google.com/sdk/gcloud/reference/logging/logs/list",
    "notes": "Google Cloud CLI; use an authorized project and appropriate read permissions.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-gcp-011",
    "os": "gcp",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "gcloud services list --available",
    "title": "Available services",
    "description": "List services available to the project.",
    "source": "https://docs.cloud.google.com/sdk/gcloud/reference/services/list",
    "notes": "Google Cloud CLI; use an authorized project and appropriate read permissions.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-gcp-012",
    "os": "gcp",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "gcloud compute operations list",
    "title": "Compute operation history",
    "description": "List compute operations in the project.",
    "source": "https://docs.cloud.google.com/sdk/gcloud/reference/compute/operations/list",
    "notes": "Google Cloud CLI; use an authorized project and appropriate read permissions.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack03-gcp-013",
    "os": "gcp",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "gcloud config list compute/",
    "title": "Compute CLI settings",
    "description": "Display locally configured compute properties.",
    "source": "https://docs.cloud.google.com/sdk/gcloud/reference/config/list",
    "notes": "Google Cloud CLI; use an authorized project and appropriate read permissions.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "cloud",
      "inventory"
    ]
  },
  {
    "id": "pack04-containers-001",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "docker system df",
    "title": "Docker disk usage",
    "description": "Summarize daemon storage consumption.",
    "source": "https://docs.docker.com/reference/cli/docker/system/df/",
    "notes": "Requires Docker CLI and authorized daemon access.",
    "tools": [
      "docker"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-002",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "docker system df -v",
    "title": "Detailed Docker storage",
    "description": "Break down image, container and volume usage.",
    "source": "https://docs.docker.com/reference/cli/docker/system/df/",
    "notes": "Requires Docker CLI and authorized daemon access.",
    "tools": [
      "docker"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-003",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "docker ps --size",
    "title": "Container sizes",
    "description": "Show writable and virtual sizes for running containers.",
    "source": "https://docs.docker.com/reference/cli/docker/container/ls/",
    "notes": "Requires Docker CLI and authorized daemon access.",
    "tools": [
      "docker"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-004",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "docker ps -a --filter status=exited",
    "title": "Stopped containers",
    "description": "List containers in exited state.",
    "source": "https://docs.docker.com/reference/cli/docker/container/ls/",
    "notes": "Requires Docker CLI and authorized daemon access.",
    "tools": [
      "docker"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-005",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "docker ps --filter health=unhealthy",
    "title": "Unhealthy containers",
    "description": "List running containers with unhealthy health checks.",
    "source": "https://docs.docker.com/reference/cli/docker/container/ls/",
    "notes": "Requires Docker CLI and authorized daemon access.",
    "tools": [
      "docker"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-006",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "docker images --digests",
    "title": "Image digests",
    "description": "Show image digests alongside tags.",
    "source": "https://docs.docker.com/reference/cli/docker/image/ls/",
    "notes": "Requires Docker CLI and authorized daemon access.",
    "tools": [
      "docker"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-007",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "docker images --filter dangling=true",
    "title": "Dangling images",
    "description": "List dangling local images.",
    "source": "https://docs.docker.com/reference/cli/docker/image/ls/",
    "notes": "Requires Docker CLI and authorized daemon access.",
    "tools": [
      "docker"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-008",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "docker volume ls --filter dangling=true",
    "title": "Unused volumes",
    "description": "List volumes not referenced by containers.",
    "source": "https://docs.docker.com/reference/cli/docker/volume/ls/",
    "notes": "Requires Docker CLI and authorized daemon access.",
    "tools": [
      "docker"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-009",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "kubectl get deployments",
    "title": "Deployments",
    "description": "List deployment readiness.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/",
    "notes": "Requires kubectl, correct context and permission to list the resource; current namespace unless specified.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-010",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "kubectl get statefulsets",
    "title": "StatefulSets",
    "description": "List stateful workload controllers.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/",
    "notes": "Requires kubectl, correct context and permission to list the resource; current namespace unless specified.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-011",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "kubectl get daemonsets",
    "title": "DaemonSets",
    "description": "List node workload controllers.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/",
    "notes": "Requires kubectl, correct context and permission to list the resource; current namespace unless specified.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-012",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "kubectl get jobs",
    "title": "Jobs",
    "description": "List batch workloads.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/",
    "notes": "Requires kubectl, correct context and permission to list the resource; current namespace unless specified.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-013",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "kubectl get cronjobs",
    "title": "CronJobs",
    "description": "List scheduled jobs.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/",
    "notes": "Requires kubectl, correct context and permission to list the resource; current namespace unless specified.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-014",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "kubectl get resourcequotas",
    "title": "Resource quotas",
    "description": "List namespace quota usage.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/",
    "notes": "Requires kubectl, correct context and permission to list the resource; current namespace unless specified.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-015",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "kubectl get persistentvolumeclaims",
    "title": "Volume claims",
    "description": "List namespace storage claims.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/",
    "notes": "Requires kubectl, correct context and permission to list the resource; current namespace unless specified.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-containers-016",
    "os": "containers",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "kubectl get horizontalpodautoscalers",
    "title": "Autoscalers",
    "description": "List workload autoscaling status.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/",
    "notes": "Requires kubectl, correct context and permission to list the resource; current namespace unless specified.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-017",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "psql -d appdb -c '\\dt'",
    "title": "PostgreSQL tables",
    "description": "List visible tables.",
    "source": "https://www.postgresql.org/docs/current/app-psql.html",
    "notes": "Requires psql and authorized connection to an existing database; replace appdb with database name.",
    "tools": [
      "psql"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-018",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "psql -d appdb -c '\\dn'",
    "title": "PostgreSQL schemas",
    "description": "List non-system schemas.",
    "source": "https://www.postgresql.org/docs/current/app-psql.html",
    "notes": "Requires psql and authorized connection to an existing database; replace appdb with database name.",
    "tools": [
      "psql"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-019",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "psql -d appdb -c '\\dv'",
    "title": "PostgreSQL views",
    "description": "List visible views.",
    "source": "https://www.postgresql.org/docs/current/app-psql.html",
    "notes": "Requires psql and authorized connection to an existing database; replace appdb with database name.",
    "tools": [
      "psql"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-020",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "psql -d appdb -c '\\di'",
    "title": "PostgreSQL indexes",
    "description": "List visible indexes.",
    "source": "https://www.postgresql.org/docs/current/app-psql.html",
    "notes": "Requires psql and authorized connection to an existing database; replace appdb with database name.",
    "tools": [
      "psql"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-021",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "psql -d appdb -c '\\ds'",
    "title": "PostgreSQL sequences",
    "description": "List visible sequences.",
    "source": "https://www.postgresql.org/docs/current/app-psql.html",
    "notes": "Requires psql and authorized connection to an existing database; replace appdb with database name.",
    "tools": [
      "psql"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-022",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "psql -d appdb -c '\\conninfo'",
    "title": "Connection information",
    "description": "Display current connection details.",
    "source": "https://www.postgresql.org/docs/current/app-psql.html",
    "notes": "Requires psql and authorized connection to an existing database; replace appdb with database name.",
    "tools": [
      "psql"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-023",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "sqlite3 -readonly sample.db '.tables'",
    "title": "SQLite tables",
    "description": "List tables and views.",
    "source": "https://sqlite.org/cli.html",
    "notes": "Requires sqlite3 and an existing authorized local database; replace sample.db with its path. Read-only mode.",
    "tools": [
      "sqlite3"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-024",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "sqlite3 -readonly sample.db '.schema'",
    "title": "SQLite schema",
    "description": "Display schema definitions.",
    "source": "https://sqlite.org/cli.html",
    "notes": "Requires sqlite3 and an existing authorized local database; replace sample.db with its path. Read-only mode.",
    "tools": [
      "sqlite3"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-025",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "sqlite3 -readonly sample.db '.indexes'",
    "title": "SQLite indexes",
    "description": "List index names.",
    "source": "https://sqlite.org/cli.html",
    "notes": "Requires sqlite3 and an existing authorized local database; replace sample.db with its path. Read-only mode.",
    "tools": [
      "sqlite3"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-database-026",
    "os": "database",
    "category": "enumeration",
    "subcategory": "bash",
    "command": "sqlite3 -readonly sample.db '.databases'",
    "title": "SQLite databases",
    "description": "List attached database files.",
    "source": "https://sqlite.org/cli.html",
    "notes": "Requires sqlite3 and an existing authorized local database; replace sample.db with its path. Read-only mode.",
    "tools": [
      "sqlite3"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-027",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "wc -c sample.txt",
    "title": "Byte count",
    "description": "Count file bytes.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/wc-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "wc"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-028",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "wc -m sample.txt",
    "title": "Character count",
    "description": "Count characters in current locale.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/wc-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "wc"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-029",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "wc -L sample.txt",
    "title": "Maximum line width",
    "description": "Report maximum display width of lines.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/wc-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "wc"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-030",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "du -h --max-depth=1 .",
    "title": "Directory size breakdown",
    "description": "Summarize usage one directory level deep.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/du-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "du"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-031",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "du -sh --apparent-size .",
    "title": "Apparent directory size",
    "description": "Report apparent rather than allocated size.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/du-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "du"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-032",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "sort -c sample.txt",
    "title": "Check sorted order",
    "description": "Check whether lines are already sorted.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sort-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "sort"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-033",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "sort -u sample.txt",
    "title": "Unique sorted lines",
    "description": "Print sorted lines with duplicates removed.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sort-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "sort"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-034",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "realpath -e sample.txt",
    "title": "Canonical existing path",
    "description": "Resolve absolute path requiring all components to exist.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/realpath-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "realpath"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-035",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "head -c 64 sample.txt",
    "title": "First 64 bytes",
    "description": "Print at most the first 64 bytes.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/head-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "head"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "pack04-files-036",
    "os": "files",
    "category": "awareness",
    "subcategory": "bash",
    "command": "tail -c 64 sample.txt",
    "title": "Last 64 bytes",
    "description": "Print at most the final 64 bytes.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/tail-invocation.html",
    "notes": "GNU coreutils; replace sample.txt with a readable local file. Output only.",
    "tools": [
      "tail"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "final-windows-099",
    "os": "windows",
    "category": "access-controls",
    "subcategory": "powershell",
    "command": "Get-Acl -LiteralPath .",
    "title": "Inspect file ACL",
    "description": "Inspect file ACL.",
    "source": "https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-acl",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "Get-Acl"
    ],
    "tags": [
      "windows",
      "inspection"
    ]
  },
  {
    "id": "final-windows-100",
    "os": "windows",
    "category": "scheduled-tasks",
    "subcategory": "powershell",
    "command": "Get-ScheduledTask",
    "title": "Scheduled task inventory",
    "description": "Scheduled task inventory.",
    "source": "https://learn.microsoft.com/powershell/module/scheduledtasks/get-scheduledtask",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "Get-ScheduledTask"
    ],
    "tags": [
      "windows",
      "inspection"
    ]
  },
  {
    "id": "final-windows-101",
    "os": "windows",
    "category": "security-controls",
    "subcategory": "powershell",
    "command": "Get-NetFirewallProfile",
    "title": "Firewall profiles",
    "description": "Firewall profiles.",
    "source": "https://learn.microsoft.com/powershell/module/netsecurity/get-netfirewallprofile",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "Get-NetFirewallProfile"
    ],
    "tags": [
      "windows",
      "inspection"
    ]
  },
  {
    "id": "final-windows-102",
    "os": "windows",
    "category": "security-controls",
    "subcategory": "powershell",
    "command": "Get-MpComputerStatus",
    "title": "Defender status",
    "description": "Defender status.",
    "source": "https://learn.microsoft.com/powershell/module/defender/get-mpcomputerstatus",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "Get-MpComputerStatus"
    ],
    "tags": [
      "windows",
      "inspection"
    ]
  },
  {
    "id": "final-linux-103",
    "os": "linux",
    "category": "capabilities",
    "subcategory": "bash",
    "command": "grep '^Cap' /proc/self/status",
    "title": "Inspect process capability masks",
    "description": "Inspect process capability masks.",
    "source": "https://man7.org/linux/man-pages/man5/proc_pid_status.5.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "grep"
    ],
    "tags": [
      "linux",
      "inspection"
    ]
  },
  {
    "id": "final-linux-104",
    "os": "linux",
    "category": "namespaces",
    "subcategory": "bash",
    "command": "lsns",
    "title": "List namespaces",
    "description": "List namespaces.",
    "source": "https://man7.org/linux/man-pages/man8/lsns.8.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "lsns"
    ],
    "tags": [
      "linux",
      "inspection"
    ]
  },
  {
    "id": "final-linux-105",
    "os": "linux",
    "category": "access-controls",
    "subcategory": "bash",
    "command": "getfacl .",
    "title": "Inspect directory ACL",
    "description": "Inspect directory ACL.",
    "source": "https://man7.org/linux/man-pages/man1/getfacl.1.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "getfacl"
    ],
    "tags": [
      "linux",
      "inspection"
    ]
  },
  {
    "id": "final-ad-106",
    "os": "ad",
    "category": "ad-cs",
    "subcategory": "powershell",
    "command": "Get-ChildItem Cert:\\LocalMachine",
    "title": "Inspect local certificate stores",
    "description": "Inspect local certificate stores.",
    "source": "https://learn.microsoft.com/powershell/module/microsoft.powershell.security/about/about_certificate_provider",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "Get-ChildItem"
    ],
    "tags": [
      "ad",
      "inspection"
    ]
  },
  {
    "id": "final-network-107",
    "os": "network",
    "category": "dns",
    "subcategory": "bash",
    "command": "resolvectl status",
    "title": "Inspect resolver configuration",
    "description": "Inspect resolver configuration.",
    "source": "https://www.freedesktop.org/software/systemd/man/latest/resolvectl.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "resolvectl"
    ],
    "tags": [
      "network",
      "inspection"
    ]
  },
  {
    "id": "final-network-108",
    "os": "network",
    "category": "traffic-analysis",
    "subcategory": "bash",
    "command": "ip -s link show",
    "title": "Display interface counters",
    "description": "Display interface counters.",
    "source": "https://man7.org/linux/man-pages/man8/ip-link.8.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "ip"
    ],
    "tags": [
      "network",
      "inspection"
    ]
  },
  {
    "id": "final-web-109",
    "os": "web",
    "category": "session-management",
    "subcategory": "bash",
    "command": "curl -sS -D - -o /dev/null https://example.com/",
    "title": "Inspect response headers",
    "description": "Inspect response headers.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "curl"
    ],
    "tags": [
      "web",
      "inspection"
    ]
  },
  {
    "id": "final-web-110",
    "os": "web",
    "category": "tls",
    "subcategory": "bash",
    "command": "curl -vI https://example.com/",
    "title": "Inspect TLS connection",
    "description": "Inspect TLS connection.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "curl"
    ],
    "tags": [
      "web",
      "inspection"
    ]
  },
  {
    "id": "final-api-111",
    "os": "api",
    "category": "input-validation",
    "subcategory": "bash",
    "command": "python3 -m json.tool response.json",
    "title": "Check JSON syntax",
    "description": "Check JSON syntax.",
    "source": "https://docs.python.org/3/library/json.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "python3"
    ],
    "tags": [
      "api",
      "inspection"
    ]
  },
  {
    "id": "final-api-112",
    "os": "api",
    "category": "input-validation",
    "subcategory": "bash",
    "command": "jq -e 'type == \"object\"' response.json",
    "title": "Check JSON object type",
    "description": "Check JSON object type.",
    "source": "https://jqlang.org/manual/",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "jq"
    ],
    "tags": [
      "api",
      "inspection"
    ]
  },
  {
    "id": "final-aws-113",
    "os": "aws",
    "category": "iam",
    "subcategory": "bash",
    "command": "aws iam get-account-password-policy",
    "title": "Inspect account password policy",
    "description": "Inspect account password policy.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/iam/get-account-password-policy.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "aws"
    ],
    "tags": [
      "aws",
      "inspection"
    ]
  },
  {
    "id": "final-aws-114",
    "os": "aws",
    "category": "storage-security",
    "subcategory": "bash",
    "command": "aws s3control get-public-access-block --account-id ACCOUNT_ID",
    "title": "Inspect account public access block",
    "description": "Inspect account public access block.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/s3control/get-public-access-block.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "aws"
    ],
    "tags": [
      "aws",
      "inspection"
    ]
  },
  {
    "id": "final-azure-115",
    "os": "azure",
    "category": "rbac",
    "subcategory": "bash",
    "command": "az role definition list",
    "title": "List role definitions",
    "description": "List role definitions.",
    "source": "https://learn.microsoft.com/cli/azure/role/definition",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "az"
    ],
    "tags": [
      "azure",
      "inspection"
    ]
  },
  {
    "id": "final-azure-116",
    "os": "azure",
    "category": "key-vault",
    "subcategory": "bash",
    "command": "az keyvault list",
    "title": "List vault resources",
    "description": "List vault resources.",
    "source": "https://learn.microsoft.com/cli/azure/keyvault",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "az"
    ],
    "tags": [
      "azure",
      "inspection"
    ]
  },
  {
    "id": "final-gcp-117",
    "os": "gcp",
    "category": "iam",
    "subcategory": "bash",
    "command": "gcloud iam roles list",
    "title": "List predefined roles",
    "description": "List predefined roles.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/iam/roles/list",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "gcp",
      "inspection"
    ]
  },
  {
    "id": "final-gcp-118",
    "os": "gcp",
    "category": "organization-policies",
    "subcategory": "bash",
    "command": "gcloud org-policies list --project=PROJECT_ID",
    "title": "List project policies",
    "description": "List project policies.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/org-policies/list",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "gcp",
      "inspection"
    ]
  },
  {
    "id": "final-gcp-119",
    "os": "gcp",
    "category": "logging",
    "subcategory": "bash",
    "command": "gcloud logging sinks list",
    "title": "List log sinks",
    "description": "List log sinks.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/logging/sinks/list",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "gcp",
      "inspection"
    ]
  },
  {
    "id": "final-containers-120",
    "os": "containers",
    "category": "container-escape-assessment",
    "subcategory": "bash",
    "command": "grep -E '^(CapEff|NoNewPrivs|Seccomp):' /proc/self/status",
    "title": "Inspect current process restrictions",
    "description": "Inspect current process restrictions.",
    "source": "https://man7.org/linux/man-pages/man5/proc_pid_status.5.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "grep"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "final-containers-121",
    "os": "containers",
    "category": "isolation",
    "subcategory": "bash",
    "command": "ls -l /proc/self/ns",
    "title": "Inspect current namespace identifiers",
    "description": "Inspect current namespace identifiers.",
    "source": "https://man7.org/linux/man-pages/man7/namespaces.7.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "ls"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "final-containers-122",
    "os": "containers",
    "category": "runtime-security",
    "subcategory": "bash",
    "command": "docker info --format '{{json .SecurityOptions}}'",
    "title": "Inspect daemon security options",
    "description": "Inspect daemon security options.",
    "source": "https://docs.docker.com/reference/cli/docker/system/info/",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "docker"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "final-containers-123",
    "os": "containers",
    "category": "kubernetes-rbac",
    "subcategory": "bash",
    "command": "kubectl auth can-i get pods",
    "title": "Check current authorization for pods",
    "description": "Check current authorization for pods.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_auth/kubectl_auth_can-i/",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "containers",
      "inspection"
    ]
  },
  {
    "id": "final-database-124",
    "os": "database",
    "category": "permissions",
    "subcategory": "sql",
    "command": "SELECT * FROM information_schema.table_privileges WHERE grantee = current_user;",
    "title": "Inspect PostgreSQL table grants",
    "description": "Inspect PostgreSQL table grants.",
    "source": "https://www.postgresql.org/docs/current/infoschema-table-privileges.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "SELECT"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "final-database-125",
    "os": "database",
    "category": "configuration",
    "subcategory": "sql",
    "command": "SHOW server_version;",
    "title": "Inspect PostgreSQL server version",
    "description": "Inspect PostgreSQL server version.",
    "source": "https://www.postgresql.org/docs/current/sql-show.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "SHOW"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "final-database-126",
    "os": "database",
    "category": "auditing",
    "subcategory": "sql",
    "command": "SHOW log_statement;",
    "title": "Inspect PostgreSQL logging configuration",
    "description": "Inspect PostgreSQL logging configuration.",
    "source": "https://www.postgresql.org/docs/current/runtime-config-logging.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "SHOW"
    ],
    "tags": [
      "database",
      "inspection"
    ]
  },
  {
    "id": "final-files-127",
    "os": "files",
    "category": "permissions",
    "subcategory": "bash",
    "command": "stat -c '%a %n' file.txt",
    "title": "Inspect file mode",
    "description": "Inspect file mode.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/stat-invocation.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "stat"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "final-files-128",
    "os": "files",
    "category": "integrity",
    "subcategory": "bash",
    "command": "sha512sum file.txt",
    "title": "Compute SHA-512 digest",
    "description": "Compute SHA-512 digest.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sha2-utilities.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "sha512sum"
    ],
    "tags": [
      "files",
      "inspection"
    ]
  },
  {
    "id": "final-crypto-129",
    "os": "crypto",
    "category": "certificates",
    "subcategory": "bash",
    "command": "openssl x509 -in cert.pem -noout -dates",
    "title": "Inspect certificate validity",
    "description": "Inspect certificate validity.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-x509/",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "crypto",
      "inspection"
    ]
  },
  {
    "id": "final-crypto-130",
    "os": "crypto",
    "category": "certificates",
    "subcategory": "bash",
    "command": "openssl x509 -in cert.pem -noout -subject -issuer",
    "title": "Inspect certificate subject and issuer",
    "description": "Inspect certificate subject and issuer.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-x509/",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "crypto",
      "inspection"
    ]
  },
  {
    "id": "final-crypto-131",
    "os": "crypto",
    "category": "hashing",
    "subcategory": "bash",
    "command": "openssl dgst -sha384 file.txt",
    "title": "Compute SHA-384 digest",
    "description": "Compute SHA-384 digest.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-dgst/",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "crypto",
      "inspection"
    ]
  },
  {
    "id": "final-crypto-132",
    "os": "crypto",
    "category": "tls",
    "subcategory": "bash",
    "command": "openssl ciphers -v",
    "title": "Inspect supported local cipher suites",
    "description": "Inspect supported local cipher suites.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-ciphers/",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "crypto",
      "inspection"
    ]
  },
  {
    "id": "final-forensics-133",
    "os": "forensics",
    "category": "event-logs",
    "subcategory": "powershell",
    "command": "Get-WinEvent -ListLog *",
    "title": "Inspect available Windows event logs",
    "description": "Inspect available Windows event logs.",
    "source": "https://learn.microsoft.com/powershell/module/microsoft.powershell.diagnostics/get-winevent",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "Get-WinEvent"
    ],
    "tags": [
      "forensics",
      "inspection"
    ]
  },
  {
    "id": "final-forensics-134",
    "os": "forensics",
    "category": "timeline-analysis",
    "subcategory": "bash",
    "command": "stat file.txt",
    "title": "Inspect file timestamps",
    "description": "Inspect file timestamps.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/stat-invocation.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "stat"
    ],
    "tags": [
      "forensics",
      "inspection"
    ]
  },
  {
    "id": "final-forensics-135",
    "os": "forensics",
    "category": "processes",
    "subcategory": "bash",
    "command": "ps -eo pid,lstart,comm",
    "title": "Display process start times",
    "description": "Display process start times.",
    "source": "https://man7.org/linux/man-pages/man1/ps.1.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "ps"
    ],
    "tags": [
      "forensics",
      "inspection"
    ]
  },
  {
    "id": "final-scripting-136",
    "os": "scripting",
    "category": "powershell",
    "subcategory": "powershell",
    "command": "Get-Command Get-Process -Syntax",
    "title": "Inspect command parameters",
    "description": "Inspect command parameters.",
    "source": "https://learn.microsoft.com/powershell/module/microsoft.powershell.core/get-command",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "Get-Command"
    ],
    "tags": [
      "scripting",
      "inspection"
    ]
  },
  {
    "id": "final-scripting-137",
    "os": "scripting",
    "category": "bash",
    "subcategory": "bash",
    "command": "bash -n script.sh",
    "title": "Validate shell script syntax",
    "description": "Validate shell script syntax.",
    "source": "https://www.gnu.org/software/bash/manual/html_node/Invoking-Bash.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "bash"
    ],
    "tags": [
      "scripting",
      "inspection"
    ]
  },
  {
    "id": "final-scripting-138",
    "os": "scripting",
    "category": "text-processing",
    "subcategory": "bash",
    "command": "wc -l file.txt",
    "title": "Count lines in text file",
    "description": "Count lines in text file.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/wc-invocation.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "wc"
    ],
    "tags": [
      "scripting",
      "inspection"
    ]
  },
  {
    "id": "final-scripting-139",
    "os": "scripting",
    "category": "text-processing",
    "subcategory": "bash",
    "command": "sort -u file.txt",
    "title": "Sort unique lines",
    "description": "Sort unique lines.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sort-invocation.html",
    "notes": "Read-only inspection. Requires the named utility, appropriate permissions and replacement of example paths or identifiers where applicable. Documentation link supplied; live verification pending.",
    "tools": [
      "sort"
    ],
    "tags": [
      "scripting",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-001",
    "os": "containers",
    "category": "container-escape-assessment",
    "subcategory": "bash",
    "command": "docker container inspect --format '{{json .HostConfig.Privileged}}' mycontainer",
    "title": "Privileged mode review",
    "description": "Check whether privileged mode is configured.",
    "source": "https://docs.docker.com/reference/cli/docker/container/inspect/",
    "notes": "Run from an authorized Docker administration context; replace mycontainer.",
    "tools": [
      "docker"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-002",
    "os": "containers",
    "category": "container-escape-assessment",
    "subcategory": "bash",
    "command": "docker container inspect --format '{{json .HostConfig.ReadonlyRootfs}}' mycontainer",
    "title": "Root filesystem protection",
    "description": "Check whether the root filesystem is configured read-only.",
    "source": "https://docs.docker.com/reference/cli/docker/container/inspect/",
    "notes": "Run from an authorized Docker administration context; replace mycontainer.",
    "tools": [
      "docker"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-003",
    "os": "containers",
    "category": "container-escape-assessment",
    "subcategory": "bash",
    "command": "docker container inspect --format '{{json .HostConfig.SecurityOpt}}' mycontainer",
    "title": "Security option review",
    "description": "Review configured confinement options; empty options do not prove absence of defaults.",
    "source": "https://docs.docker.com/reference/cli/docker/container/inspect/",
    "notes": "Run from an authorized Docker administration context; replace mycontainer.",
    "tools": [
      "docker"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-004",
    "os": "containers",
    "category": "container-escape-assessment",
    "subcategory": "bash",
    "command": "docker container inspect --format '{{json .AppArmorProfile}}' mycontainer",
    "title": "AppArmor profile",
    "description": "Review the configured AppArmor profile.",
    "source": "https://docs.docker.com/reference/cli/docker/container/inspect/",
    "notes": "Run from an authorized Docker administration context; replace mycontainer.",
    "tools": [
      "docker"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-005",
    "os": "containers",
    "category": "container-escape-assessment",
    "subcategory": "bash",
    "command": "docker container inspect --format '{{json .Config.User}}' mycontainer",
    "title": "Configured container user",
    "description": "Review the configured user; this is not proof of effective runtime identity.",
    "source": "https://docs.docker.com/reference/cli/docker/container/inspect/",
    "notes": "Run from an authorized Docker administration context; replace mycontainer.",
    "tools": [
      "docker"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-006",
    "os": "containers",
    "category": "container-escape-assessment",
    "subcategory": "bash",
    "command": "kubectl get pod mypod -n mynamespace -o jsonpath='{.spec.securityContext}'",
    "title": "Pod security context",
    "description": "Review declared workload confinement settings against the applicable Pod Security Standard.",
    "source": "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    "notes": "Requires get permission for the named pod; replace placeholders. Missing fields may inherit defaults.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-007",
    "os": "containers",
    "category": "container-escape-assessment",
    "subcategory": "bash",
    "command": "kubectl get pod mypod -n mynamespace -o jsonpath='{.spec.containers[*].securityContext}'",
    "title": "Container security contexts",
    "description": "Review declared workload confinement settings against the applicable Pod Security Standard.",
    "source": "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    "notes": "Requires get permission for the named pod; replace placeholders. Missing fields may inherit defaults.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-008",
    "os": "containers",
    "category": "container-escape-assessment",
    "subcategory": "bash",
    "command": "kubectl get pod mypod -n mynamespace -o jsonpath='{.spec.initContainers[*].securityContext}'",
    "title": "Init container security contexts",
    "description": "Review declared workload confinement settings against the applicable Pod Security Standard.",
    "source": "https://kubernetes.io/docs/concepts/security/pod-security-standards/",
    "notes": "Requires get permission for the named pod; replace placeholders. Missing fields may inherit defaults.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-009",
    "os": "containers",
    "category": "isolation",
    "subcategory": "bash",
    "command": "cat /proc/self/uid_map",
    "title": "User ID mapping",
    "description": "Inspect the current process user namespace mapping.",
    "source": "https://man7.org/linux/man-pages/man5/proc.5.html",
    "notes": "Linux procfs required; interpret in the current execution context.",
    "tools": [
      "cat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-010",
    "os": "containers",
    "category": "isolation",
    "subcategory": "bash",
    "command": "cat /proc/self/gid_map",
    "title": "Group ID mapping",
    "description": "Inspect the current process group namespace mapping.",
    "source": "https://man7.org/linux/man-pages/man5/proc.5.html",
    "notes": "Linux procfs required; interpret in the current execution context.",
    "tools": [
      "cat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-011",
    "os": "containers",
    "category": "isolation",
    "subcategory": "bash",
    "command": "cat /proc/self/cgroup",
    "title": "Cgroup membership",
    "description": "Review current process resource-control membership.",
    "source": "https://man7.org/linux/man-pages/man5/proc.5.html",
    "notes": "Linux procfs required; interpret in the current execution context.",
    "tools": [
      "cat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-012",
    "os": "containers",
    "category": "runtime-security",
    "subcategory": "bash",
    "command": "docker version",
    "title": "Runtime version inventory",
    "description": "Record runtime configuration for compatibility and security baseline review.",
    "source": "https://docs.docker.com/reference/cli/docker/version/",
    "notes": "Authorized Docker client access required; fields depend on runtime version.",
    "tools": [
      "docker"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-013",
    "os": "containers",
    "category": "runtime-security",
    "subcategory": "bash",
    "command": "docker info --format \"{{.CgroupDriver}}\"",
    "title": "Cgroup driver",
    "description": "Record runtime configuration for compatibility and security baseline review.",
    "source": "https://docs.docker.com/reference/cli/docker/system/info/",
    "notes": "Authorized Docker client access required; fields depend on runtime version.",
    "tools": [
      "docker"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-014",
    "os": "containers",
    "category": "runtime-security",
    "subcategory": "bash",
    "command": "docker info --format \"{{.CgroupVersion}}\"",
    "title": "Cgroup version",
    "description": "Record runtime configuration for compatibility and security baseline review.",
    "source": "https://docs.docker.com/reference/cli/docker/system/info/",
    "notes": "Authorized Docker client access required; fields depend on runtime version.",
    "tools": [
      "docker"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-015",
    "os": "containers",
    "category": "kubernetes-rbac",
    "subcategory": "bash",
    "command": "kubectl auth can-i get deployments -n mynamespace",
    "title": "Deployment read permission",
    "description": "Check the current identity authorization without performing the requested operation.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_auth/kubectl_auth_can-i/",
    "notes": "Configured authorized cluster context; replace namespace.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-016",
    "os": "containers",
    "category": "kubernetes-rbac",
    "subcategory": "bash",
    "command": "kubectl auth can-i get services -n mynamespace",
    "title": "Service read permission",
    "description": "Check the current identity authorization without performing the requested operation.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_auth/kubectl_auth_can-i/",
    "notes": "Configured authorized cluster context; replace namespace.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-containers-017",
    "os": "containers",
    "category": "kubernetes-rbac",
    "subcategory": "bash",
    "command": "kubectl auth can-i get pods --subresource=log -n mynamespace",
    "title": "Pod log read permission",
    "description": "Check the current identity authorization without performing the requested operation.",
    "source": "https://kubernetes.io/docs/reference/kubectl/generated/kubectl_auth/kubectl_auth_can-i/",
    "notes": "Configured authorized cluster context; replace namespace.",
    "tools": [
      "kubectl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-linux-018",
    "os": "linux",
    "category": "namespaces",
    "subcategory": "bash",
    "command": "lsns -t user",
    "title": "User namespace inventory",
    "description": "List visible user namespaces.",
    "source": "https://man7.org/linux/man-pages/man8/lsns.8.html",
    "notes": "Requires the named native utility and authorized local access; replace example names where applicable.",
    "tools": [
      "lsns"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-linux-019",
    "os": "linux",
    "category": "capabilities",
    "subcategory": "bash",
    "command": "cat /proc/sys/kernel/cap_last_cap",
    "title": "Kernel capability ceiling",
    "description": "Read the highest capability number supported by the kernel.",
    "source": "https://man7.org/linux/man-pages/man7/capabilities.7.html",
    "notes": "Requires the named native utility and authorized local access; replace example names where applicable.",
    "tools": [
      "cat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-linux-020",
    "os": "linux",
    "category": "access-controls",
    "subcategory": "bash",
    "command": "getfacl -- myfile",
    "title": "File ACL review",
    "description": "Display discretionary ACL entries for a selected file.",
    "source": "https://man7.org/linux/man-pages/man1/getfacl.1.html",
    "notes": "Requires the named native utility and authorized local access; replace example names where applicable.",
    "tools": [
      "getfacl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-windows-021",
    "os": "windows",
    "category": "scheduled-tasks",
    "subcategory": "powershell",
    "command": "Get-ScheduledTaskInfo -TaskName \"MyTask\"",
    "title": "Scheduled task status",
    "description": "Inspect last run and next run metadata.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtaskinfo",
    "notes": "Requires the named native utility and authorized local access; replace example names where applicable.",
    "tools": [
      "Get-ScheduledTaskInfo"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-windows-022",
    "os": "windows",
    "category": "access-controls",
    "subcategory": "powershell",
    "command": "Get-Acl -LiteralPath \"C:\\Example\"",
    "title": "File access control review",
    "description": "Display the security descriptor for a selected path.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl",
    "notes": "Requires the named native utility and authorized local access; replace example names where applicable.",
    "tools": [
      "Get-Acl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-crypto-023",
    "os": "crypto",
    "category": "hashing",
    "subcategory": "bash",
    "command": "sha512sum myfile",
    "title": "SHA-512 digest",
    "description": "Calculate a file digest for integrity comparison.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sha2-utilities.html",
    "notes": "Requires the named native utility and authorized local access; replace example names where applicable.",
    "tools": [
      "sha512sum"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-files-024",
    "os": "files",
    "category": "integrity",
    "subcategory": "bash",
    "command": "sha256sum --check checksums.txt",
    "title": "Verify checksum manifest",
    "description": "Compare local files against a trusted checksum manifest.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sha2-utilities.html",
    "notes": "Requires the named native utility and authorized local access; replace example names where applicable.",
    "tools": [
      "sha256sum"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "targeted-forensics-025",
    "os": "forensics",
    "category": "event-logs",
    "subcategory": "powershell",
    "command": "Get-WinEvent -ListLog System",
    "title": "System log metadata",
    "description": "Review system event log configuration and record counts.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent",
    "notes": "Requires the named native utility and authorized local access; replace example names where applicable.",
    "tools": [
      "Get-WinEvent"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-windows-security-controls-001",
    "os": "windows",
    "category": "security-controls",
    "subcategory": "powershell",
    "command": "Get-NetFirewallProfile -Name Domain",
    "title": "Inspect domain firewall profile",
    "description": "Inspect domain firewall profile.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-NetFirewallProfile"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-windows-security-controls-002",
    "os": "windows",
    "category": "security-controls",
    "subcategory": "powershell",
    "command": "Get-NetFirewallProfile -Name Public",
    "title": "Inspect public firewall profile",
    "description": "Inspect public firewall profile.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallprofile",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-NetFirewallProfile"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-windows-scheduled-tasks-003",
    "os": "windows",
    "category": "scheduled-tasks",
    "subcategory": "powershell",
    "command": "Get-ScheduledTask -TaskPath \"\\Microsoft\\Windows\\*\"",
    "title": "Inspect Windows scheduled tasks",
    "description": "Inspect Windows scheduled tasks.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-ScheduledTask"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-windows-scheduled-tasks-004",
    "os": "windows",
    "category": "scheduled-tasks",
    "subcategory": "powershell",
    "command": "Get-ScheduledTask | Group-Object State",
    "title": "Summarize task states",
    "description": "Summarize task states.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-ScheduledTask"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-windows-access-controls-005",
    "os": "windows",
    "category": "access-controls",
    "subcategory": "powershell",
    "command": "Get-Acl -LiteralPath . | Select-Object Owner",
    "title": "Inspect directory owner",
    "description": "Inspect directory owner.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-Acl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-windows-access-controls-006",
    "os": "windows",
    "category": "access-controls",
    "subcategory": "powershell",
    "command": "Get-Acl -LiteralPath . | Select-Object -ExpandProperty Access",
    "title": "Inspect directory access rules",
    "description": "Inspect directory access rules.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-acl",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-Acl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-linux-namespaces-007",
    "os": "linux",
    "category": "namespaces",
    "subcategory": "bash",
    "command": "lsns -t mnt",
    "title": "Inspect mount namespaces",
    "description": "Inspect mount namespaces.",
    "source": "https://man7.org/linux/man-pages/man8/lsns.8.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "lsns"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-linux-namespaces-008",
    "os": "linux",
    "category": "namespaces",
    "subcategory": "bash",
    "command": "lsns -t net",
    "title": "Inspect network namespaces",
    "description": "Inspect network namespaces.",
    "source": "https://man7.org/linux/man-pages/man8/lsns.8.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "lsns"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-linux-access-controls-009",
    "os": "linux",
    "category": "access-controls",
    "subcategory": "bash",
    "command": "getfacl -d .",
    "title": "Inspect default directory ACL",
    "description": "Inspect default directory ACL.",
    "source": "https://man7.org/linux/man-pages/man1/getfacl.1.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "getfacl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-linux-access-controls-010",
    "os": "linux",
    "category": "access-controls",
    "subcategory": "bash",
    "command": "getfacl -n .",
    "title": "Display numeric ACL identities",
    "description": "Display numeric ACL identities.",
    "source": "https://man7.org/linux/man-pages/man1/getfacl.1.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "getfacl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-linux-capabilities-011",
    "os": "linux",
    "category": "capabilities",
    "subcategory": "bash",
    "command": "grep '^CapBnd:' /proc/self/status",
    "title": "Inspect capability bounding set",
    "description": "Inspect capability bounding set.",
    "source": "https://man7.org/linux/man-pages/man5/proc_pid_status.5.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "grep"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-linux-capabilities-012",
    "os": "linux",
    "category": "capabilities",
    "subcategory": "bash",
    "command": "grep '^CapEff:' /proc/self/status",
    "title": "Inspect effective capabilities",
    "description": "Inspect effective capabilities.",
    "source": "https://man7.org/linux/man-pages/man5/proc_pid_status.5.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "grep"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-aws-iam-013",
    "os": "aws",
    "category": "iam",
    "subcategory": "bash",
    "command": "aws iam list-account-aliases",
    "title": "Inspect account aliases",
    "description": "Inspect account aliases.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/iam/list-account-aliases.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "aws"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-aws-storage-security-014",
    "os": "aws",
    "category": "storage-security",
    "subcategory": "bash",
    "command": "aws s3api get-bucket-encryption --bucket BUCKET",
    "title": "Inspect bucket encryption",
    "description": "Inspect bucket encryption.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/s3api/get-bucket-encryption.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "aws"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-aws-storage-security-015",
    "os": "aws",
    "category": "storage-security",
    "subcategory": "bash",
    "command": "aws s3api get-bucket-versioning --bucket BUCKET",
    "title": "Inspect bucket versioning",
    "description": "Inspect bucket versioning.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/s3api/get-bucket-versioning.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "aws"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-azure-key-vault-016",
    "os": "azure",
    "category": "key-vault",
    "subcategory": "bash",
    "command": "az keyvault show --name VAULT",
    "title": "Inspect vault configuration",
    "description": "Inspect vault configuration.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/keyvault",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "az"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-azure-key-vault-017",
    "os": "azure",
    "category": "key-vault",
    "subcategory": "bash",
    "command": "az keyvault list --resource-group GROUP",
    "title": "Inspect vaults in resource group",
    "description": "Inspect vaults in resource group.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/keyvault",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "az"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-azure-rbac-018",
    "os": "azure",
    "category": "rbac",
    "subcategory": "bash",
    "command": "az role definition list --name Reader",
    "title": "Inspect Reader role",
    "description": "Inspect Reader role.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/role/definition",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "az"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-azure-rbac-019",
    "os": "azure",
    "category": "rbac",
    "subcategory": "bash",
    "command": "az role definition list --custom-role-only true",
    "title": "Inspect custom role definitions",
    "description": "Inspect custom role definitions.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/role/definition",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "az"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-azure-network-020",
    "os": "azure",
    "category": "network",
    "subcategory": "bash",
    "command": "az network nsg show --resource-group GROUP --name NSG",
    "title": "Inspect network security group",
    "description": "Inspect network security group.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/network/nsg",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "az"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-azure-network-021",
    "os": "azure",
    "category": "network",
    "subcategory": "bash",
    "command": "az network nsg list --resource-group GROUP",
    "title": "Inspect resource group security groups",
    "description": "Inspect resource group security groups.",
    "source": "https://learn.microsoft.com/en-us/cli/azure/network/nsg",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "az"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-gcp-iam-022",
    "os": "gcp",
    "category": "iam",
    "subcategory": "bash",
    "command": "gcloud iam roles list --project=PROJECT_ID",
    "title": "Inspect project custom roles",
    "description": "Inspect project custom roles.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/iam/roles/list",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-gcp-iam-023",
    "os": "gcp",
    "category": "iam",
    "subcategory": "bash",
    "command": "gcloud iam roles list --organization=ORG_ID",
    "title": "Inspect organization custom roles",
    "description": "Inspect organization custom roles.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/iam/roles/list",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-gcp-logging-024",
    "os": "gcp",
    "category": "logging",
    "subcategory": "bash",
    "command": "gcloud logging sinks list --project=PROJECT_ID",
    "title": "Inspect project log sinks",
    "description": "Inspect project log sinks.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/logging/sinks/list",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-gcp-logging-025",
    "os": "gcp",
    "category": "logging",
    "subcategory": "bash",
    "command": "gcloud logging sinks list --organization=ORG_ID",
    "title": "Inspect organization log sinks",
    "description": "Inspect organization log sinks.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/logging/sinks/list",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-gcp-organization-policies-026",
    "os": "gcp",
    "category": "organization-policies",
    "subcategory": "bash",
    "command": "gcloud org-policies list --organization=ORG_ID",
    "title": "Inspect organization policies",
    "description": "Inspect organization policies.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/org-policies/list",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-gcp-organization-policies-027",
    "os": "gcp",
    "category": "organization-policies",
    "subcategory": "bash",
    "command": "gcloud org-policies list --folder=FOLDER_ID",
    "title": "Inspect folder policies",
    "description": "Inspect folder policies.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/org-policies/list",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-gcp-network-028",
    "os": "gcp",
    "category": "network",
    "subcategory": "bash",
    "command": "gcloud compute firewall-rules list --format=json",
    "title": "Inspect firewall rules as JSON",
    "description": "Inspect firewall rules as JSON.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/compute/firewall-rules/list",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-gcp-network-029",
    "os": "gcp",
    "category": "network",
    "subcategory": "bash",
    "command": "gcloud compute firewall-rules list --sort-by=priority",
    "title": "Inspect firewall rules by priority",
    "description": "Inspect firewall rules by priority.",
    "source": "https://cloud.google.com/sdk/gcloud/reference/compute/firewall-rules/list",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "gcloud"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-database-auditing-030",
    "os": "database",
    "category": "auditing",
    "subcategory": "sql",
    "command": "SHOW log_connections;",
    "title": "Inspect connection logging",
    "description": "Inspect connection logging.",
    "source": "https://www.postgresql.org/docs/current/sql-show.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "psql"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-database-auditing-031",
    "os": "database",
    "category": "auditing",
    "subcategory": "sql",
    "command": "SHOW log_disconnections;",
    "title": "Inspect disconnection logging",
    "description": "Inspect disconnection logging.",
    "source": "https://www.postgresql.org/docs/current/sql-show.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "psql"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-database-configuration-032",
    "os": "database",
    "category": "configuration",
    "subcategory": "sql",
    "command": "SHOW ssl;",
    "title": "Inspect server TLS setting",
    "description": "Inspect server TLS setting.",
    "source": "https://www.postgresql.org/docs/current/sql-show.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "psql"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-database-configuration-033",
    "os": "database",
    "category": "configuration",
    "subcategory": "sql",
    "command": "SHOW password_encryption;",
    "title": "Inspect password encryption setting",
    "description": "Inspect password encryption setting.",
    "source": "https://www.postgresql.org/docs/current/sql-show.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "psql"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-database-permissions-034",
    "os": "database",
    "category": "permissions",
    "subcategory": "sql",
    "command": "SELECT has_schema_privilege(current_user, 'public', 'USAGE');",
    "title": "Check current user schema usage",
    "description": "Check current user schema usage.",
    "source": "https://www.postgresql.org/docs/current/functions-info.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "psql"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-database-permissions-035",
    "os": "database",
    "category": "permissions",
    "subcategory": "sql",
    "command": "SELECT current_user, session_user;",
    "title": "Inspect current and session identity",
    "description": "Inspect current and session identity.",
    "source": "https://www.postgresql.org/docs/current/functions-info.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "psql"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-crypto-tls-036",
    "os": "crypto",
    "category": "tls",
    "subcategory": "bash",
    "command": "openssl ciphers -s -tls1_2",
    "title": "List supported TLS 1.2 ciphers",
    "description": "List supported TLS 1.2 ciphers.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-ciphers/",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-crypto-tls-037",
    "os": "crypto",
    "category": "tls",
    "subcategory": "bash",
    "command": "openssl ciphers -s -tls1_3",
    "title": "List supported TLS 1.3 ciphers",
    "description": "List supported TLS 1.3 ciphers.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-ciphers/",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-crypto-certificates-038",
    "os": "crypto",
    "category": "certificates",
    "subcategory": "bash",
    "command": "openssl x509 -in cert.pem -noout -serial",
    "title": "Inspect certificate serial",
    "description": "Inspect certificate serial.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-x509/",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-crypto-certificates-039",
    "os": "crypto",
    "category": "certificates",
    "subcategory": "bash",
    "command": "openssl x509 -in cert.pem -noout -fingerprint -sha256",
    "title": "Inspect certificate SHA-256 fingerprint",
    "description": "Inspect certificate SHA-256 fingerprint.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-x509/",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-crypto-hashing-040",
    "os": "crypto",
    "category": "hashing",
    "subcategory": "bash",
    "command": "openssl dgst -sha512 file.txt",
    "title": "Calculate SHA-512 digest",
    "description": "Calculate SHA-512 digest.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-dgst/",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-crypto-hashing-041",
    "os": "crypto",
    "category": "hashing",
    "subcategory": "bash",
    "command": "openssl dgst -sha224 file.txt",
    "title": "Calculate SHA-224 digest",
    "description": "Calculate SHA-224 digest.",
    "source": "https://docs.openssl.org/3.0/man1/openssl-dgst/",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "openssl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-files-permissions-042",
    "os": "files",
    "category": "permissions",
    "subcategory": "bash",
    "command": "stat -c '%A %n' file.txt",
    "title": "Inspect symbolic file permissions",
    "description": "Inspect symbolic file permissions.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/stat-invocation.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "stat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-files-permissions-043",
    "os": "files",
    "category": "permissions",
    "subcategory": "bash",
    "command": "stat -c '%U %G %n' file.txt",
    "title": "Inspect file owner and group",
    "description": "Inspect file owner and group.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/stat-invocation.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "stat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-files-integrity-044",
    "os": "files",
    "category": "integrity",
    "subcategory": "bash",
    "command": "sha512sum --check checksums.sha512",
    "title": "Verify SHA-512 manifest",
    "description": "Verify SHA-512 manifest.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sha2-utilities.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "sha512sum"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-files-integrity-045",
    "os": "files",
    "category": "integrity",
    "subcategory": "bash",
    "command": "sha384sum file.txt",
    "title": "Calculate SHA-384 file digest",
    "description": "Calculate SHA-384 file digest.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sha2-utilities.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "sha512sum"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-forensics-event-logs-046",
    "os": "forensics",
    "category": "event-logs",
    "subcategory": "powershell",
    "command": "Get-WinEvent -ListLog Application",
    "title": "Inspect application log configuration",
    "description": "Inspect application log configuration.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-WinEvent"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-forensics-event-logs-047",
    "os": "forensics",
    "category": "event-logs",
    "subcategory": "powershell",
    "command": "Get-WinEvent -LogName System -MaxEvents 20",
    "title": "Review recent system events",
    "description": "Review recent system events.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-WinEvent"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-forensics-processes-048",
    "os": "forensics",
    "category": "processes",
    "subcategory": "bash",
    "command": "ps -eo pid,ppid,comm",
    "title": "Inspect process parent relationships",
    "description": "Inspect process parent relationships.",
    "source": "https://man7.org/linux/man-pages/man1/ps.1.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "ps"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-forensics-processes-049",
    "os": "forensics",
    "category": "processes",
    "subcategory": "bash",
    "command": "ps -eo pid,etime,comm",
    "title": "Inspect process elapsed times",
    "description": "Inspect process elapsed times.",
    "source": "https://man7.org/linux/man-pages/man1/ps.1.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "ps"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-forensics-timeline-analysis-050",
    "os": "forensics",
    "category": "timeline-analysis",
    "subcategory": "bash",
    "command": "stat -c '%y %n' file.txt",
    "title": "Inspect file modification time",
    "description": "Inspect file modification time.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/stat-invocation.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "stat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-forensics-timeline-analysis-051",
    "os": "forensics",
    "category": "timeline-analysis",
    "subcategory": "bash",
    "command": "stat -c '%z %n' file.txt",
    "title": "Inspect file metadata change time",
    "description": "Inspect file metadata change time.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/stat-invocation.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "stat"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-network-dns-052",
    "os": "network",
    "category": "dns",
    "subcategory": "bash",
    "command": "resolvectl dns",
    "title": "Inspect per-link DNS servers",
    "description": "Inspect per-link DNS servers.",
    "source": "https://www.freedesktop.org/software/systemd/man/latest/resolvectl.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "resolvectl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-network-dns-053",
    "os": "network",
    "category": "dns",
    "subcategory": "bash",
    "command": "resolvectl domain",
    "title": "Inspect per-link DNS domains",
    "description": "Inspect per-link DNS domains.",
    "source": "https://www.freedesktop.org/software/systemd/man/latest/resolvectl.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "resolvectl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-network-traffic-analysis-054",
    "os": "network",
    "category": "traffic-analysis",
    "subcategory": "bash",
    "command": "ip -s -s link show",
    "title": "Inspect detailed interface counters",
    "description": "Inspect detailed interface counters.",
    "source": "https://man7.org/linux/man-pages/man8/ip-link.8.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "ip"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-network-traffic-analysis-055",
    "os": "network",
    "category": "traffic-analysis",
    "subcategory": "bash",
    "command": "ip -s link show dev eth0",
    "title": "Inspect interface traffic counters",
    "description": "Inspect interface traffic counters.",
    "source": "https://man7.org/linux/man-pages/man8/ip-link.8.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "ip"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-scripting-bash-056",
    "os": "scripting",
    "category": "bash",
    "subcategory": "bash",
    "command": "bash -n -v script.sh",
    "title": "Check shell syntax and display input",
    "description": "Check shell syntax and display input.",
    "source": "https://www.gnu.org/software/bash/manual/html_node/The-Set-Builtin.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "bash"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-scripting-bash-057",
    "os": "scripting",
    "category": "bash",
    "subcategory": "bash",
    "command": "bash -c \"help read\"",
    "title": "Inspect Bash read builtin help",
    "description": "Inspect Bash read builtin help.",
    "source": "https://www.gnu.org/software/bash/manual/html_node/Bash-Builtins.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "bash"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-scripting-powershell-058",
    "os": "scripting",
    "category": "powershell",
    "subcategory": "powershell",
    "command": "Get-Command -CommandType Cmdlet",
    "title": "List available cmdlets",
    "description": "List available cmdlets.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/get-command",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-Command"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-scripting-powershell-059",
    "os": "scripting",
    "category": "powershell",
    "subcategory": "powershell",
    "command": "Get-Command Get-ChildItem -Syntax",
    "title": "Inspect file listing syntax",
    "description": "Inspect file listing syntax.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/get-command",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-Command"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-scripting-text-processing-060",
    "os": "scripting",
    "category": "text-processing",
    "subcategory": "bash",
    "command": "sort -n numbers.txt",
    "title": "Sort numeric lines",
    "description": "Sort numeric lines.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sort-invocation.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "sort"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-scripting-text-processing-061",
    "os": "scripting",
    "category": "text-processing",
    "subcategory": "bash",
    "command": "sort -c file.txt",
    "title": "Check whether lines are sorted",
    "description": "Check whether lines are sorted.",
    "source": "https://www.gnu.org/software/coreutils/manual/html_node/sort-invocation.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "sort"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-api-input-validation-062",
    "os": "api",
    "category": "input-validation",
    "subcategory": "bash",
    "command": "jq -e 'type == \"array\"' response.json",
    "title": "Validate JSON array type",
    "description": "Validate JSON array type.",
    "source": "https://jqlang.org/manual/",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "jq"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-api-input-validation-063",
    "os": "api",
    "category": "input-validation",
    "subcategory": "bash",
    "command": "jq -e 'type == \"object\" and has(\"id\")' response.json",
    "title": "Validate object with id field",
    "description": "Validate object with id field.",
    "source": "https://jqlang.org/manual/",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "jq"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-web-tls-064",
    "os": "web",
    "category": "tls",
    "subcategory": "bash",
    "command": "curl --tlsv1.2 --tls-max 1.2 -I https://example.com/",
    "title": "Check HTTPS with TLS 1.2",
    "description": "Check HTTPS with TLS 1.2.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "curl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-web-tls-065",
    "os": "web",
    "category": "tls",
    "subcategory": "bash",
    "command": "curl --tlsv1.3 -I https://example.com/",
    "title": "Check HTTPS with TLS 1.3",
    "description": "Check HTTPS with TLS 1.3.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "curl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-web-session-management-066",
    "os": "web",
    "category": "session-management",
    "subcategory": "bash",
    "command": "curl -I https://example.com/",
    "title": "Inspect response headers for session attributes",
    "description": "Inspect response headers for session attributes.",
    "source": "https://curl.se/docs/manpage.html",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "curl"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-ad-ad-cs-067",
    "os": "ad",
    "category": "ad-cs",
    "subcategory": "powershell",
    "command": "Get-ChildItem Cert:\\LocalMachine\\Root | Select-Object Subject,NotAfter",
    "title": "Inspect trusted root certificate expiry",
    "description": "Inspect trusted root certificate expiry.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-childitem",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-ChildItem"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-ad-ad-cs-068",
    "os": "ad",
    "category": "ad-cs",
    "subcategory": "powershell",
    "command": "Get-ChildItem Cert:\\LocalMachine\\CA | Select-Object Subject,NotAfter",
    "title": "Inspect intermediate certificate expiry",
    "description": "Inspect intermediate certificate expiry.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-childitem",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-ChildItem"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "gap03-ad-network-069",
    "os": "ad",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-ADReplicationSiteLink -Filter *",
    "title": "Inspect directory site links",
    "description": "Inspect directory site links.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-adreplicationsitelink",
    "notes": "Read-only inspection. Requires the relevant utility and authorized access; replace example paths or identifiers as needed.",
    "tools": [
      "Get-ADReplicationSiteLink"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  }
];
