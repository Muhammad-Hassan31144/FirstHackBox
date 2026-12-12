import {test} from 'node:test';
import assert from 'node:assert/strict';
import {allCommands,CATEGORIES} from '../src/data/index.js';
import {sourceAdditions} from '../src/data/source-additions.js';
import {readFileSync} from 'node:fs';
test('new references have unique ids, commands and source links',()=>{
 assert.equal(new Set(allCommands.map(e=>e.id)).size,allCommands.length);
 for(const e of sourceAdditions){assert.ok(CATEGORIES[e.category]);assert.match(e.source,/^https:\/\//);assert.equal(allCommands.filter(x=>x.os===e.os&&x.command===e.command).length,1);}
});
test('default page size is nine',()=>assert.match(readFileSync(new URL('../src/App.jsx',import.meta.url),'utf8'),/\[pageSize,setPageSize\]=useState\(9\)/));
