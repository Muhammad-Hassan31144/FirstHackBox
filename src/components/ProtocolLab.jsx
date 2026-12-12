import { useState } from 'react';
import { protocols } from '../data/protocols';
export default function ProtocolLab() {
  const [id,setId]=useState('kerberos');
  const [step,setStep]=useState(0);
  const [advanced,setAdvanced]=useState(false);
  const protocol=protocols.find(p=>p.id===id);
  const [from,to,label,basic,detail]=protocol.steps[step];
  const button='px-4 py-2 rounded-lg bg-gray-700 hover:bg-gray-600 disabled:opacity-40 disabled:cursor-not-allowed';
  return <main className="flex-1 p-4 lg:p-6 space-y-4">
    <h2 className="text-2xl font-bold">Protocol lab</h2>
    <p className="text-gray-400">Explore normal protocol exchanges one message at a time. These are conceptual simulations, not live network traffic.</p>
    <div className="flex flex-wrap gap-2" aria-label="Select protocol">{protocols.map(p=><button key={p.id} aria-pressed={id===p.id} className={`${button} ${id===p.id?'ring-2 ring-blue-500':''}`} onClick={()=>{setId(p.id);setStep(0);}}>{p.title}</button>)}</div>
    <section className="bg-gray-800 border border-gray-700 rounded-lg p-4 space-y-4">
      <h3 className="text-xl font-bold">{protocol.title}</h3><p className="text-gray-400">{protocol.summary}</p>
      <label className="flex gap-2 items-center"><input type="checkbox" checked={advanced} onChange={e=>setAdvanced(e.target.checked)}/> Show technical details</label>
      <div className="flex flex-wrap gap-2">{protocol.actors.map((actor,i)=><div key={actor} className={`flex-1 min-w-24 text-center p-3 rounded-lg border ${i===from||i===to?'border-blue-500 bg-gray-700':'border-gray-700'}`}>{actor}</div>)}</div>
      <div aria-live="polite" className="bg-gray-900 border border-gray-700 rounded-lg p-4 space-y-3">
        <p className="text-sm text-gray-400">Step {step+1} of {protocol.steps.length}</p>
        <p className="font-semibold text-blue-400">{protocol.actors[from]} → {protocol.actors[to]}</p><h4 className="font-mono font-bold">{label}</h4><p>{basic}</p>{advanced&&<p className="text-gray-300">{detail}</p>}
      </div>
      <div className="flex flex-wrap gap-2"><button className={button} disabled={step===0} onClick={()=>setStep(s=>s-1)}>Previous</button><button className={button} disabled={step===protocol.steps.length-1} onClick={()=>setStep(s=>s+1)}>Next</button><button className={button} onClick={()=>setStep(0)}>Restart</button></div>
      <ol className="space-y-2" aria-label="Exchange timeline">{protocol.steps.map(([a,b,name],i)=><li key={i}><button aria-current={i===step?'step':undefined} className={`w-full text-left p-2 rounded ${i===step?'bg-gray-700 text-blue-400':'text-gray-400 hover:bg-gray-700'}`} onClick={()=>setStep(i)}>{i+1}. {name} — {protocol.actors[a]} → {protocol.actors[b]}</button></li>)}</ol>
      <a className="text-blue-400 underline" href={protocol.reference} target="_blank" rel="noreferrer">Protocol specification</a>
    </section>
  </main>;
}
