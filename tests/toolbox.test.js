import {test} from 'node:test';
import assert from 'node:assert/strict';
import {subnet,timestamp} from '../src/utils/toolbox.js';
test('subnet boundaries',()=>{assert.deepEqual(subnet('192.0.2.10/24'),{network:'192.0.2.0',last:'192.0.2.255',mask:'255.255.255.0',addresses:256});assert.equal(subnet('255.255.255.255/32').last,'255.255.255.255');assert.equal(subnet('1.2.3.4/0').addresses,4294967296);assert.throws(()=>subnet('256.1.1.1/24'));assert.throws(()=>subnet('1.2.3.4/33'));});
test('timestamp validation',()=>{assert.equal(timestamp('0'),'1970-01-01T00:00:00.000Z');assert.throws(()=>timestamp('abc'));assert.throws(()=>timestamp('999999999999999999999'));});
