import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { relayAssembly } from './fixture-build.mjs';
import { readFileSync } from 'node:fs';
import { finalizeEvent } from 'nostr-tools';
import { disposablePeer, seal } from '../pilot.mjs';

const a = disposablePeer(), b = disposablePeer();
const request = seal(a, b.pin, 23194, { probe: 'interop' });
const reply = seal(b, a.pin, 23195, { echo: 'interop' }, request.id);
function policy(sender, recipient, kind, requestId = null) {
  return {
    Sender: sender.pin.pubkey,
    SigningSpki: sender.pin.signing.export({ format: 'der', type: 'spki' }).toString('base64'),
    Recipient: recipient.pin.pubkey, Kind: kind, RequestId: requestId,
  };
}
const outbound = policy(a, b, 23194), inbound = policy(b, a, 23195, request.id);
const input = [
  [request, outbound, 'accept'],
  [reply, inbound, 'accept'],
  [request, { ...outbound, SigningSpki: inbound.SigningSpki }, 'reject'],
  [reply, { ...inbound, RequestId: '0'.repeat(64) }, 'reject'],
  [finalizeEvent({ ...request, tags: request.tags.slice(0, -1) }, a.secret), outbound, 'reject'],
  [{ ...request, sig: '0'.repeat(128) }, outbound, 'reject'],
  [{ ...request, id: '0'.repeat(64) }, outbound, 'reject'],
];
const names = ['signed-request', 'bound-reply', 'wrong-pq-pin', 'wrong-request-reference', 'missing-pq-proof', 'invalid-outer-signature', 'incorrect-event-id'];
let cases = input.map(([event, policy, expected], i) => ({ name: names[i], event, policy, expected }));
if (process.argv[2] === '--export') {
  console.log(JSON.stringify(cases));
  process.exit(0);
}
if (process.argv[2] === '--replay') {
  cases = JSON.parse(readFileSync(process.argv[3], 'utf8'));
  assert.deepEqual(cases.map(row => row.name), names);
  assert.deepEqual(cases.map(row => row.expected), input.map(row => row[2]));
}
const result = spawnSync(process.env.DOTNET_HOST_PATH || 'dotnet', [relayAssembly], {
  input: JSON.stringify(cases.map(({event, policy}) => ({ event, policy }))), encoding: 'utf8',
});
if (result.error) throw result.error;
assert.equal(result.status, 0, result.stderr || result.stdout);
assert.deepEqual(result.stdout.trim().split(/\r?\n/), cases.map(row => row.expected));
console.log('Verified 2 accepted and 5 rejected JavaScript-to-.NET admission fixtures.');
