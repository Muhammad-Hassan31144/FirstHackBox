export function search(entries, query) {
 const terms=query.toLowerCase().trim().split(/\s+/).filter(Boolean);
 return entries.filter(e=>terms.every(t=>{const m=t.match(/^(os|tool|category):(.+)$/);if(m)return String(m[1]==='tool'?e.tools.join(' '):e[m[1]]).toLowerCase().includes(m[2]);return [e.title,e.command,e.example,e.description,e.os,e.category,e.subcategory,...e.tools,...e.tags].join(' ').toLowerCase().includes(t);}));
}
export function read(key,fallback){try{return JSON.parse(localStorage.getItem(key))??fallback}catch{return fallback}}
export function markdown(entries){return '# FirstHackBox references\n\n'+entries.map(e=>`## ${e.title}\n\n${e.description}\n\n${e.personalNote ? `Personal note: ${e.personalNote}\n\n` : ""}\`\`\`\n${e.command}\n\`\`\`\n`).join('\n');}
export function toggle(ids,id){return ids.includes(id)?ids.filter(x=>x!==id):[id,...ids]}
