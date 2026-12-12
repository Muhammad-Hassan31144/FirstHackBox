import { useState } from 'react';
import { subnet, timestamp } from '../utils/toolbox';
export default function Toolbox() {
  const [ip,setIp] = useState('192.0.2.10/24');
  const [time,setTime] = useState('0');
  const [term,setTerm] = useState('');
  const glossary = [['DNS','Resolves names to records such as IP addresses.'],['Kerberos','Ticket-based network authentication protocol.'],['LDAP','Protocol for accessing directory information.'],['TLS','Protects data in transit using authenticated encryption.'],['CIDR','Notation for an IP network and its prefix length.'],['RBAC','Assigns permissions through roles.'],['MFA','Requires more than one authentication factor.']];
  let network, date;
  try { network = subnet(ip); } catch(e) { network = e.message; }
  try { date = timestamp(time); } catch(e) { date = e.message; }
  const field = 'block w-full bg-gray-700 border border-gray-600 rounded-lg p-3 focus:ring-2 focus:ring-blue-500 mt-2 text-gray-100';
  return <main className="p-4 lg:p-6 flex-1 space-y-6"><h2 className="text-2xl font-bold">Learning toolbox</h2><p className="text-gray-400">Local calculations and foundational terminology. No data leaves your browser.</p><div className="grid gap-4 lg:grid-cols-2"><section className="bg-gray-800 border border-gray-700 p-4 rounded-lg"><h3 className="font-bold">IPv4 subnet calculator</h3><label>Address and prefix<input className={field} value={ip} onChange={e=>setIp(e.target.value)}/></label><div className="mt-4" aria-live="polite">{typeof network==='string'?network:<dl>{Object.entries(network).map(([k,v])=><div key={k} className="flex justify-between gap-3"><dt>{k}</dt><dd>{v}</dd></div>)}</dl>}</div><p className="text-sm text-gray-400 mt-3">Last address is the end of the range; /31 and /32 have special host semantics.</p></section><section className="bg-gray-800 border border-gray-700 p-4 rounded-lg"><h3 className="font-bold">Unix timestamp</h3><label>Seconds since epoch<input className={field} value={time} onChange={e=>setTime(e.target.value)}/></label><p className="mt-4 break-all" aria-live="polite">{date}</p></section></div><section className="bg-gray-800 border border-gray-700 p-4 rounded-lg"><h3 className="font-bold">Security glossary</h3><label>Filter terms<input className={field} value={term} onChange={e=>setTerm(e.target.value)}/></label><dl className="space-y-3 mt-4">{glossary.filter(x=>x.join(' ').toLowerCase().includes(term.toLowerCase())).map(([k,v])=><div key={k}><dt className="font-semibold">{k}</dt><dd className="text-gray-300">{v}</dd></div>)}</dl></section></main>;
}
