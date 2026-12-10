import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { publishedAssembly } from '../fixture-build.mjs';
import { run } from './verify.mjs';

const output = execFileSync(process.env.DOTNET_HOST_PATH || 'dotnet', [publishedAssembly, '--check-pairing-json'],
  { encoding: 'utf8', timeout: 5000, windowsHide: true });
const serializers = JSON.parse(output);
assert.equal(serializers.oldFields, 5);
assert.equal(serializers.strictOldReaderRejectsUnknown, true);
const rows = [];
for (const name of ['model-legacy', 'model-valid', 'model-absent', 'model-loss', 'model-reference', 'model-trusted-ref',
  'model-issuer', 'model-bad-approval', 'model-swapped-kem', 'model-swapped-signing', 'model-uri-service', 'model-uri-relay',
  'model-uri-scheme', 'model-duplicate-relay', 'model-client', 'model-stored-secret', 'model-uri-secret']) {
  const row = await run(name);
  rows.push({ scenario: name, accepted: row.accepted, stage: row.stage, requests: row.requests.length,
    scheme: row.requests[0]?.scheme, requestId: row.requestId, replyId: row.replyId });
}
console.log(JSON.stringify({ observedUTC: new Date().toISOString(), serializers, rows }, null, 2));
