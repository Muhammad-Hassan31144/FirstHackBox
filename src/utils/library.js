export function searchLibrary(entries, query) {
  const words = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  return entries.filter(entry => {
    const text = [entry.title, entry.description, entry.os, entry.category, entry.subcategory, ...(entry.tags || []), ...(entry.tools || [])].join(' ').toLowerCase();
    return words.every(word => text.includes(word));
  });
}
export function readIds(storage, key) {
  try { const value = JSON.parse(storage.getItem(key)); return Array.isArray(value) ? [...new Set(value.filter(x => typeof x === 'string'))] : []; } catch { return []; }
}
export function toggleId(ids, id) { return ids.includes(id) ? ids.filter(x => x !== id) : [id, ...ids]; }
export function recentIds(ids, id) { return [id, ...ids.filter(x => x !== id)].slice(0, 30); }
