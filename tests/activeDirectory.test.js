import {test} from 'node:test';
import assert from 'node:assert/strict';
import {lessons,filterLessons,readProgress} from '../src/data/activeDirectory.js';
test('AD lessons have unique IDs and valid answers',()=>{assert.equal(lessons.length,12);assert.equal(new Set(lessons.map(l=>l.id)).size,12);for(const l of lessons){assert.ok(l.options[l.answer]);assert.ok(l.explanation&&l.detail);}});
test('AD lesson search and category filtering',()=>{assert.ok(filterLessons('service account').some(l=>l.id==='spn'));assert.ok(filterLessons('', 'Authorization').every(l=>l.category==='Authorization'));assert.equal(filterLessons('not-a-real-term').length,0);});
test('AD progress handles corrupt storage and unknown IDs',()=>{assert.deepEqual(readProgress({getItem:()=> '["spn","spn","unknown"]'}),['spn']);assert.deepEqual(readProgress({getItem:()=> '{'}),[]);assert.deepEqual(readProgress({getItem:()=>{throw Error('blocked');}}),[]);});
