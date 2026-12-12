export function subnet(value) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(value.trim());
  if (!match) throw new Error('Enter IPv4/CIDR, e.g. 192.0.2.10/24');
  const octets = match.slice(1,5).map(Number), prefix = Number(match[5]);
  if (octets.some(x => x > 255) || prefix > 32) throw new Error('Invalid IPv4 address or prefix');
  const ip = octets.reduce((a,b) => a*256+b,0), size = 2**(32-prefix), start = Math.floor(ip/size)*size;
  const format = n => [24,16,8,0].map(s => (n >>> s)&255).join('.');
  return { network: format(start), last: format(start+size-1), mask: format(2**32-size), addresses: size };
}
export function timestamp(value) {
  if (!/^-?\d+$/.test(value.trim())) throw new Error('Enter integer Unix seconds');
  const d = new Date(Number(value)*1000);
  if (!Number.isFinite(d.getTime())) throw new Error('Timestamp out of range');
  return d.toISOString();
}
