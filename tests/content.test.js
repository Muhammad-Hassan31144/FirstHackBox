import { test } from 'node:test';
import assert from 'node:assert/strict';
import { windowsCommands } from '../src/data/windows-commands.js';
import { linuxCommands } from '../src/data/linux-commands.js';
import { windowsLoggingCommands, linuxLoggingCommands } from '../src/data/logging-evasion-commands.js';
const entries = [...windowsCommands, ...linuxCommands, ...windowsLoggingCommands, ...linuxLoggingCommands];
test('original library has at least 264 unique entries', () => {
  assert.ok(entries.length >= 264);
  assert.equal(new Set(entries.map(e => e.id)).size, entries.length);
});
test('required content fields', () => {
  for (const e of entries) {
    for (const key of ['id','title','description','command','category','subcategory']) assert.ok(typeof e[key] === 'string' && e[key].trim(), key);
    assert.ok(['windows','linux'].includes(e.os));
    assert.ok(Array.isArray(e.tags) && Array.isArray(e.tools));
  }
});
