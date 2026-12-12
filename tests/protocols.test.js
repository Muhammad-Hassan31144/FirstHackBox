import test from 'node:test';
import assert from 'node:assert/strict';
import { protocols } from '../src/data/protocols.js';
test('protocol lessons have unique IDs and valid message endpoints',()=>{
 assert.equal(new Set(protocols.map(p=>p.id)).size,4);
 for(const p of protocols){assert.ok(p.steps.length>=3); for(const [a,b,...text] of p.steps){assert.ok(Number.isInteger(a)&&a>=0&&a<p.actors.length);assert.ok(Number.isInteger(b)&&b>=0&&b<p.actors.length);assert.notEqual(a,b);assert.equal(text.length,3);assert.ok(text.every(Boolean));}}
});
test('normal TCP and Kerberos exchanges are ordered',()=>{
 assert.deepEqual(protocols.find(p=>p.id==='tcp').steps.map(s=>s[2]),['SYN','SYN-ACK','ACK']);
 assert.deepEqual(protocols.find(p=>p.id==='kerberos').steps.map(s=>s[2]),['AS-REQ','AS-REP','TGS-REQ','TGS-REP','AP-REQ','AP-REP (optional)']);
});
