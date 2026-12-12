const rows = [
  ['Get-ADReplicationSite -Filter *','Replication sites','List configured directory sites.','network','get-adreplicationsite'],
  ['Get-ADReplicationSubnet -Filter *','Directory subnets','List subnet objects used for site mapping.','network','get-adreplicationsubnet'],
  ['Get-ADOptionalFeature -Filter *','Optional directory features','List available optional directory features.','awareness','get-adoptionalfeature'],
  ['Get-ADComputer -Filter *','Computer inventory','Retrieve computer objects from the directory.','enumeration','get-adcomputer']
];
export const documented = rows.map(([command,title,description,category,slug])=>({id:`documented-${slug}`,os:'ad',category,subcategory:'powershell',title,command,description,tools:[command.split(' ')[0]],tags:['directory'],notes:'Requires the ActiveDirectory PowerShell module and directory access.',source:`https://learn.microsoft.com/en-us/powershell/module/activedirectory/${slug}`}));
