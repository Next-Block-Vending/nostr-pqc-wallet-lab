import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { disposablePeer, open, seal } from './pilot.mjs';
import { EnrollmentStore, issueEnrollment } from './enrollment.mjs';

test('both endpoints resolve operator-signed PQ keys; rotation and revocation survive reopening', t => {
  const dir = mkdtempSync(join(tmpdir(), 'pqc-enrollment-'));
  const path = join(dir, 'pins.sqlite');
  const root = generateKeyPairSync('ml-dsa-65');
  const scope = 'nextblock-isolated-fixture';
  const caller = disposablePeer(), recipient = disposablePeer(), fresh = disposablePeer();
  const rotated = { ...fresh, secret: caller.secret, pin: { ...fresh.pin, pubkey: caller.pin.pubkey } };
  let store = new EnrollmentStore(path, root.publicKey, scope);
  t.after(() => { store.close(); rmSync(dir, { recursive: true, force: true }); });
  const issue = (pin, epoch, revoked = false) => issueEnrollment(root.privateKey, scope, pin, epoch, 100, 400, revoked);
  const old = issue(caller.pin, 1);
  store.apply(old, 150); store.apply(issue(recipient.pin, 1), 150);
  const original = seal(caller, store.resolve(recipient.pin.pubkey, 150), 23194, { msg: 'first epoch' });
  assert.deepEqual(open(recipient, store.resolve(caller.pin.pubkey, 150), original, 23194), { msg: 'first epoch' });
  store.apply(issue(rotated.pin, 2), 150);
  store.close(); store = new EnrollmentStore(path, root.publicKey, scope);
  assert.throws(() => store.apply(old, 150), /generation/);
  assert.throws(() => open(recipient, store.resolve(caller.pin.pubkey, 150), original, 23194), /PQ signature/);
  const next = seal(recipient, store.resolve(caller.pin.pubkey, 150), 23194, { msg: 'rotated' });
  const sender = store.resolve(recipient.pin.pubkey, 150);
  assert.deepEqual(open(rotated, sender, next, 23194), { msg: 'rotated' });
  assert.throws(() => open(caller, sender, next, 23194));
  store.apply(issue(rotated.pin, 3, true), 150);
  assert.throws(() => store.resolve(caller.pin.pubkey, 150), /Inactive/);
  assert.throws(() => store.apply(issue(rotated.pin, 2), 150), /generation/);
  assert.throws(() => store.resolve(recipient.pin.pubkey, 400), /Inactive/);
  store.close(); store = new EnrollmentStore(path, root.publicKey, scope);
  assert.throws(() => store.resolve(recipient.pin.pubkey, 150), /Inactive/);
});

test('identical enrollment redelivery is idempotent, conflicting records at the same generation are refused', t => {
  const root = generateKeyPairSync('ml-dsa-65'), peer = disposablePeer(), other = disposablePeer();
  const store = new EnrollmentStore(':memory:', root.publicKey, 'fixture');
  t.after(() => store.close());
  const issue = pin => issueEnrollment(root.privateKey, 'fixture', pin, 1, 100, 200);
  store.apply(issue(peer.pin), 150);
  store.apply(issue(peer.pin), 151);
  assert.throws(() => store.apply(issue({ ...other.pin, pubkey: peer.pin.pubkey }), 152), /generation/);
  assert.deepEqual(store.resolve(peer.pin.pubkey, 153).kem, Buffer.from(peer.pin.kem));
});

test('reject an untrusted issuer or scope and require current validity', t => {
  const root = generateKeyPairSync('ml-dsa-65'), other = generateKeyPairSync('ml-dsa-65');
  const pin = disposablePeer().pin, store = new EnrollmentStore(':memory:', root.publicKey, 'fixture');
  t.after(() => store.close());
  const issue = (key, scope) => issueEnrollment(key, scope, pin, 1, 100, 200);
  assert.throws(() => store.apply(issue(other.privateKey, 'fixture'), 120), /signature/);
  assert.throws(() => store.apply(issue(root.privateKey, 'elsewhere'), 120), /fields/);
  assert.throws(() => store.apply(issue(root.privateKey, 'fixture'), 99), /window/);
});

test('restore checks an independent complete enrollment roster including its revocations', t => {
  const dir = mkdtempSync(join(tmpdir(), 'pqc-restore-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const live = join(dir, 'current.db'), previous = join(dir, 'previous.db');
  const root = generateKeyPairSync('ml-dsa-65'), scope = 'restore-drill';
  const peer = disposablePeer();
  const active = issueEnrollment(root.privateKey, scope, peer.pin, 1, 10, 100);
  const revoked = issueEnrollment(root.privateKey, scope, peer.pin, 2, 20, 100, true);
  let store = new EnrollmentStore(live, root.publicKey, scope);
  store.apply(active, 11); store.close();
  copyFileSync(live, previous);
  store = new EnrollmentStore(live, root.publicKey, scope);
  store.apply(revoked, 21); store.close();
  const restore = (path, roster) => EnrollmentStore.reopenAtCheckpoint(path, root.publicKey, scope, roster);
  assert.throws(() => restore(previous, [revoked]), /Checkpoint record/);
  assert.throws(() => restore(live, [active]), /Checkpoint record/);
  assert.throws(() => restore(live, []), /roster/);
  assert.throws(() => restore(live, [revoked, revoked]), /Duplicate/);
  store = restore(live, [revoked]);
  try { assert.throws(() => store.resolve(peer.pin.pubkey, 22), /Inactive/); }
  finally { store.close(); }
});
