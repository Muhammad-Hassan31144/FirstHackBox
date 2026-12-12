import {test} from 'node:test';
import assert from 'node:assert/strict';
import {searchLibrary,readIds,toggleId,recentIds} from '../src/utils/library.js';
const entries=[{id:'a',title:'Network basics',os:'linux',tags:['DNS']},{id:'b',title:'Network basics',os:'windows',tags:['DNS']}];
test('global metadata search across platforms',()=>{assert.equal(searchLibrary(entries,' DNS network ').length,2);assert.deepEqual(searchLibrary(entries,'windows dns').map(x=>x.id),['b']);assert.equal(searchLibrary(entries,'missing').length,0);});
test('bookmark toggle and corrupt storage',()=>{assert.deepEqual(toggleId(['a'],'a'),[]);assert.deepEqual(toggleId([],'a'),['a']);assert.deepEqual(readIds({getItem:()=>'{bad'},'x'),[]);assert.deepEqual(readIds({getItem:()=> '["a",1,"a"]'},'x'),['a']);});
test('recent ordering and cap',()=>{assert.deepEqual(recentIds(['a','b'],'b'),['b','a']);assert.equal(recentIds(Array.from({length:40},(_,i)=>String(i)),'new').length,30);});
