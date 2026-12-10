import test from 'node:test';
import assert from 'node:assert/strict';
import { finalizeEvent } from 'nostr-tools';
import { disposablePeer, open, seal, verifyEnvelope } from './pilot.mjs';

const a = disposablePeer(), b = disposablePeer(), c = disposablePeer();
const message = { probe: 'fixture: only these endpoints should read me' };
const event = seal(a, b.pin, 23194, message);
test('request and correlated reply cross a JSON wire under advertised size limits', () => {
  assert.ok(Buffer.byteLength(JSON.stringify(['EVENT', event])) < 65536);
  assert.ok(event.content.length < 32768);
  assert.ok(!JSON.stringify(event).includes(message.probe));
  assert.deepEqual(open(b, a.pin, event, 23194), message);
  const reply = seal(b, a.pin, 23195, { received: true }, event.id);
  assert.deepEqual(open(a, b.pin, reply, 23195, event.id), { received: true });
  assert.throws(() => open(a, b.pin, reply, 23195, '0'.repeat(64)));
});
test('wrong pinned PQ signer or recipient KEM cannot authenticate or decrypt', () => {
  assert.throws(() => open(b, { ...a.pin, signing: c.pin.signing }, event, 23194));
  assert.throws(() => open({ ...b, kemSecret: c.kemSecret }, a.pin, event, 23194));
});
test('reject missing proof, changed ciphertext and classical fallback even with fresh outer signatures', () => {
  for (const patch of [
    { tags: event.tags.slice(0, -1) },
    { content: event.content.slice(0, -8) },
    { tags: [['p', b.pin.pubkey], ['encryption', 'nip44'], event.tags.at(-1)] },
  ]) assert.throws(() => open(b, a.pin, finalizeEvent({ ...event, ...patch }, a.secret), 23194));
});
test('reject an event that exceeds the serialized relay budget', () => {
  assert.throws(() => seal(a, b.pin, 23194, { text: 'a'.repeat(23000) }), /budget/);
});
test('relay can verify both signatures using only public pins and the event', () => {
  const publicPin = { pubkey: a.pin.pubkey, signing: a.pin.signing };
  assert.equal(verifyEnvelope(publicPin, b.pin.pubkey, event, 23194).id, event.id);
  assert.throws(() => verifyEnvelope(publicPin, b.pin.pubkey, { ...event, id: '0'.repeat(64) }, 23194));
  assert.throws(() => verifyEnvelope(publicPin, c.pin.pubkey, event, 23194));
});
