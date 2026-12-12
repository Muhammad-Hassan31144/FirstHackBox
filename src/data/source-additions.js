const docker = 'https://docs.docker.com/reference/cli/docker/';
const kube = 'https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/';
const curl = 'https://curl.se/docs/manpage.html';
const gcp = 'https://docs.cloud.google.com/sdk/gcloud/reference/compute/firewall-rules/list';
const azure = 'https://learn.microsoft.com/en-us/cli/azure/network/nsg';
const rows = [
 ['containers','enumeration','docker container ls --size','Container disk usage','Show running containers with writable-layer size.',docker+'container/ls/'],
 ['containers','enumeration','docker container ls --no-trunc','Full container identifiers','Display running containers without truncating fields.',docker+'container/ls/'],
 ['containers','awareness','docker stats --no-stream','Container resource snapshot','Collect one CPU, memory and I/O statistics snapshot.',docker+'container/stats/'],
 ['containers','awareness','docker stats --all --no-stream','All container statistics','Include stopped containers in a resource snapshot.',docker+'container/stats/'],
 ['containers','enumeration','docker inspect --type=volume myvolume','Volume details','Inspect a named Docker volume; replace myvolume.',docker+'inspect/'],
 ['containers','enumeration','docker inspect --size mycontainer','Container filesystem size','Inspect a named container including filesystem sizes.',docker+'inspect/'],
 ['containers','awareness','docker logs --tail 50 mycontainer','Recent container logs','Retrieve the last 50 log lines from a named container.',docker+'container/logs/'],
 ['containers','awareness','docker logs --timestamps --since 10m mycontainer','Timestamped container logs','Read recent logs with timestamps.',docker+'container/logs/'],
 ['containers','enumeration','kubectl get pods -o wide','Pod placement','Show pods with additional placement information.',kube],
 ['containers','enumeration','kubectl get pods -o yaml','Pod configuration','Display pod objects in YAML in the current namespace.',kube],
 ['containers','enumeration','kubectl get services -o wide','Service details','Show services with additional columns.',kube],
 ['containers','enumeration','kubectl get nodes -o wide','Node details','Show cluster nodes with additional columns.',kube],
 ['aws','enumeration','aws ec2 describe-instances','EC2 instance inventory','Inspect instances in the configured AWS region.', 'https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-instances.html'],
 ['azure','network','az network nsg list','Network security groups','List NSGs in the active subscription.',azure],
 ['gcp','network','gcloud compute firewall-rules list','Firewall rules','Display firewall rules in the active project.',gcp],
 ['gcp','network','gcloud compute firewall-rules list --uri','Firewall resource URIs','Return resource identifiers for firewall rules.',gcp],
 ['web','network','curl --connect-timeout 5 https://example.com','Connection timeout','Limit the connection phase to five seconds.',curl],
 ['web','enumeration','curl --include https://example.com','Headers and body','Include response headers alongside the response body.',curl],
 ['web','enumeration','curl --location https://example.com','Follow redirects','Follow HTTP redirects to retrieve the destination.',curl],
 ['web','network','curl --ipv4 https://example.com','IPv4 HTTP request','Restrict name resolution and connection to IPv4.',curl],
 ['web','network','curl --ipv6 https://example.com','IPv6 HTTP request','Restrict name resolution and connection to IPv6.',curl],
 ['web','network','curl --max-time 10 https://example.com','Request time limit','Limit the complete transfer to ten seconds.',curl],
 ['api','enumeration','curl --header "Accept: application/json" https://example.com','Request JSON representation','Send an Accept header requesting JSON; server support varies.',curl],
 ['api','enumeration','curl --write-out "\\n%{http_code}\\n" https://example.com','HTTP status output','Print the HTTP response status after the body.',curl],
];
export const sourceAdditions = rows.map(([os,category,command,title,description,source],i)=>({id:`source-update-${i+1}`,os,category,subcategory:'bash',command,title,description,source,tools:[command.split(' ')[0]],tags:['documentation'],notes:'Requires the relevant CLI and authorized access. Replace example resource names with your own. Check active context before running.'}));
