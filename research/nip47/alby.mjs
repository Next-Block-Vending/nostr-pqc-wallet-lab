import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const path = process.env.ALBY_SDK_BUNDLE;
assert.ok(path, 'Set ALBY_SDK_BUNDLE to the public pinned bundle or run python verify.py');
export const digest = createHash('sha256').update(readFileSync(path)).digest('hex');
assert.equal(digest, '647557b4282f8035a1156c30f52767fe559c649dacd247d37aa2daaf5afa8f56');
const imported = await import(pathToFileURL(path));
export const { NWCClient } = globalThis.AlbySdk ?? imported.default;
assert.equal(typeof NWCClient, 'function');
