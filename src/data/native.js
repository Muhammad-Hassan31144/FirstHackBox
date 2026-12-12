export const nativeCandidates = [
  {
    "id": "native-001",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-NetIPConfiguration -All",
    "title": "All interface configurations",
    "description": "Include disconnected and virtual interfaces.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netipconfiguration",
    "notes": "Requires NetTCPIP module; local read-only query.",
    "tools": [
      "Get-NetIPConfiguration"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-002",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-NetIPConfiguration -Detailed",
    "title": "Detailed IP configuration",
    "description": "Include additional interface and DHCP information.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netipconfiguration",
    "notes": "Requires NetTCPIP module; local read-only query.",
    "tools": [
      "Get-NetIPConfiguration"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-003",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-NetIPConfiguration -AllCompartments",
    "title": "Network compartments",
    "description": "Inspect configuration across network compartments.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netipconfiguration",
    "notes": "Requires NetTCPIP module; local read-only query.",
    "tools": [
      "Get-NetIPConfiguration"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-004",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-NetCompartment",
    "title": "Network compartments inventory",
    "description": "List network compartment objects.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netcompartment",
    "notes": "Requires NetTCPIP module; local read-only query.",
    "tools": [
      "Get-NetCompartment"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-005",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-NetIPInterface",
    "title": "IP interface inventory",
    "description": "Display IP interface settings.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netipinterface",
    "notes": "Requires NetTCPIP module; local read-only query.",
    "tools": [
      "Get-NetIPInterface"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-006",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-NetIPv4Protocol",
    "title": "IPv4 protocol settings",
    "description": "Inspect system IPv4 configuration.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netipv4protocol",
    "notes": "Requires NetTCPIP module; local read-only query.",
    "tools": [
      "Get-NetIPv4Protocol"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-007",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-NetIPv6Protocol",
    "title": "IPv6 protocol settings",
    "description": "Inspect system IPv6 configuration.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netipv6protocol",
    "notes": "Requires NetTCPIP module; local read-only query.",
    "tools": [
      "Get-NetIPv6Protocol"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-008",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-NetPrefixPolicy",
    "title": "Address selection policy",
    "description": "Inspect IPv6 prefix policy.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netprefixpolicy",
    "notes": "Requires NetTCPIP module; local read-only query.",
    "tools": [
      "Get-NetPrefixPolicy"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-009",
    "os": "windows",
    "category": "network",
    "subcategory": "powershell",
    "command": "Get-NetOffloadGlobalSetting",
    "title": "Network offload settings",
    "description": "Inspect global offload configuration.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netoffloadglobalsetting",
    "notes": "Requires NetTCPIP module; local read-only query.",
    "tools": [
      "Get-NetOffloadGlobalSetting"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-010",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_OperatingSystem",
    "title": "Operating system CIM inventory",
    "description": "Inspect OS version and boot information.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-011",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_ComputerSystem",
    "title": "Computer system CIM inventory",
    "description": "Inspect machine model and domain membership.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-012",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_Processor",
    "title": "Processor inventory",
    "description": "Inspect processor properties.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-013",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_PhysicalMemory",
    "title": "Physical memory inventory",
    "description": "Inspect installed memory modules.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-014",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_LogicalDisk",
    "title": "Logical disk inventory",
    "description": "Inspect logical disk capacity and free space.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-015",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_DiskDrive",
    "title": "Physical disk inventory",
    "description": "Inspect physical disk models and sizes.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-016",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_VideoController",
    "title": "Display adapter inventory",
    "description": "Inspect display adapter properties.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-017",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_Battery",
    "title": "Battery inventory",
    "description": "Inspect available battery information.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-018",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_TimeZone",
    "title": "Time zone inventory",
    "description": "Inspect local time zone settings.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-019",
    "os": "windows",
    "category": "awareness",
    "subcategory": "powershell",
    "command": "Get-CimInstance -ClassName Win32_QuickFixEngineering",
    "title": "Installed hotfix inventory",
    "description": "Inspect hotfixes reported by CIM; not a complete update inventory.",
    "source": "https://learn.microsoft.com/en-us/powershell/module/cimcmdlets/get-ciminstance",
    "notes": "Windows CIM provider; availability varies by hardware and OS. Read-only.",
    "tools": [
      "Get-CimInstance"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-020",
    "os": "aws",
    "category": "awareness",
    "subcategory": "bash",
    "command": "aws ec2 describe-regions",
    "title": "Enabled EC2 regions",
    "description": "List regions available to the current account.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-regions.html",
    "notes": "AWS CLI v2; configured authorized identity and EC2 describe permission.",
    "tools": [
      "aws"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-021",
    "os": "aws",
    "category": "awareness",
    "subcategory": "bash",
    "command": "aws ec2 describe-regions --all-regions",
    "title": "All EC2 regions",
    "description": "Include regions not enabled for the account.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-regions.html",
    "notes": "AWS CLI v2; configured authorized identity and EC2 describe permission.",
    "tools": [
      "aws"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-022",
    "os": "aws",
    "category": "awareness",
    "subcategory": "bash",
    "command": "aws ec2 describe-regions --output table",
    "title": "EC2 regions table",
    "description": "Display region inventory as a table.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-regions.html",
    "notes": "AWS CLI v2; configured authorized identity and EC2 describe permission.",
    "tools": [
      "aws"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-023",
    "os": "aws",
    "category": "awareness",
    "subcategory": "bash",
    "command": "aws account list-regions",
    "title": "Account region status",
    "description": "List region opt-in statuses.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/account/list-regions.html",
    "notes": "AWS CLI v2; requires account:ListRegions.",
    "tools": [
      "aws"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  },
  {
    "id": "native-024",
    "os": "aws",
    "category": "awareness",
    "subcategory": "bash",
    "command": "aws account list-regions --region-opt-status-contains ENABLED",
    "title": "Opted-in regions",
    "description": "List regions with ENABLED status; excludes enabled-by-default regions.",
    "source": "https://docs.aws.amazon.com/cli/latest/reference/account/list-regions.html",
    "notes": "AWS CLI v2; requires account:ListRegions.",
    "tools": [
      "aws"
    ],
    "tags": [
      "native",
      "inspection"
    ]
  }
];
