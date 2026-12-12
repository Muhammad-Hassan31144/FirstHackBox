import { useState } from 'react';
import { lessons, filterLessons, readProgress } from '../data/activeDirectory';
const button='px-3 py-2 rounded-lg bg-gray-700 hover:bg-gray-600 disabled:opacity-40';
export default function ActiveDirectory(){
  const [query,setQuery]=useState('');
  const [category,setCategory]=useState('All');
  const [id,setId]=useState(lessons[0].id);
  const [advanced,setAdvanced]=useState(false);
  const [choice,setChoice]=useState(null);
  const [done,setDone]=useState(()=>readProgress({getItem:key=>window.localStorage.getItem(key)}));
  const [error,setError]=useState(false);
  const visible=filterLessons(query,category);
  const lesson=visible.find(l=>l.id===id)||visible[0];
  const select=id=>{setId(id);setChoice(null);};
  const save=()=>{const next=[...new Set([...done,lesson.id])];setDone(next);try{localStorage.setItem('fhb.ad.progress',JSON.stringify(next));}catch{setError(true);}};
  return <main className="flex-1 p-4 lg:p-6 space-y-4">
    <h2 className="text-2xl font-bold">Active Directory academy</h2>
    <p className="text-gray-400">Understand identity infrastructure, from directory architecture to authorization. Practice with conceptual scenarios.</p>
    <div className="bg-gray-800 border border-gray-700 rounded-lg p-4 space-y-2"><p role="status">{done.length} of {lessons.length} lessons completed</p><progress className="w-full accent-blue-500" value={done.length} max={lessons.length}/>{error&&<p className="text-gray-400">Progress could not be saved to this browser.</p>}</div>
    <div className="flex flex-wrap gap-2">{['All',...new Set(lessons.map(l=>l.category))].map(c=><button key={c} aria-pressed={category===c} className={`${button} ${category===c?'ring-2 ring-blue-500':''}`} onClick={()=>{setCategory(c);setChoice(null);}}>{c}</button>)}</div>
    <label className="block text-sm text-gray-300">Search AD lessons<input value={query} onChange={e=>{setQuery(e.target.value);setChoice(null);}} className="block w-full mt-1 p-3 bg-gray-800 border border-gray-700 rounded-lg" placeholder="Search SID, LDAP, trusts..."/></label>
    <div className="grid gap-4 lg:grid-cols-[280px_1fr]">
      <aside className="space-y-2" aria-label="Lessons">{visible.map(l=><button key={l.id} aria-current={lesson?.id===l.id?'true':undefined} onClick={()=>select(l.id)} className={`w-full text-left p-3 rounded-lg border ${lesson?.id===l.id?'bg-gray-700 border-blue-500':'bg-gray-800 border-gray-700 hover:bg-gray-700'}`}><span className="block">{done.includes(l.id)?'✓ ':''}{l.title}</span><span className="text-xs text-gray-400">{l.category}</span></button>)}</aside>
      {lesson?<section className="bg-gray-800 border border-gray-700 rounded-lg p-4 space-y-4"><h3 className="text-xl font-bold">{lesson.title}</h3><p>{lesson.basic}</p><label className="flex items-center gap-2"><input type="checkbox" checked={advanced} onChange={e=>setAdvanced(e.target.checked)}/> Show technical details</label>{advanced&&<p className="text-gray-300">{lesson.detail}</p>}
      <fieldset className="bg-gray-900 border border-gray-700 rounded-lg p-4 space-y-3"><legend className="text-blue-400 font-semibold">Knowledge check</legend><p>{lesson.question}</p>{lesson.options.map((option,i)=><button key={option} aria-pressed={choice===i} className={`block w-full text-left ${button} ${choice===i?'ring-2 ring-blue-500':''}`} onClick={()=>setChoice(i)}>{option}</button>)}{choice!==null&&<p role="status" className="text-gray-300">{choice===lesson.answer?'Correct. ':'Not quite. '}{lesson.explanation}</p>}</fieldset>
      <button className={button} disabled={choice!==lesson.answer||done.includes(lesson.id)} onClick={save}>{done.includes(lesson.id)?'Completed':'Mark completed'}</button>
      <div className="flex gap-2"><button className={button} disabled={visible.indexOf(lesson)===0} onClick={()=>select(visible[visible.indexOf(lesson)-1].id)}>Previous lesson</button><button className={button} disabled={visible.indexOf(lesson)===visible.length-1} onClick={()=>select(visible[visible.indexOf(lesson)+1].id)}>Next lesson</button></div>
      <a className="text-blue-400 underline" href="https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/" target="_blank" rel="noreferrer">Microsoft AD DS documentation</a></section>:<p className="text-gray-400">No matching lessons.</p>}
    </div>
  </main>;
}
