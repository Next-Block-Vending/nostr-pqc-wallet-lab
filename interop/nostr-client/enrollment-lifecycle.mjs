import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createCipheriv, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { copyFileSync, mkdtempSync, readdirSync, renameSync, rmSync, rmdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { publishedAssembly } from '../fixture-build.mjs';
import { DatabaseSync } from 'node:sqlite';
import { generateSecretKey, getPublicKey, SimplePool } from 'nostr-tools';
import { EnrollmentStore, issueEnrollment } from '../../enrollment.mjs';
import { disposablePeer, open, seal } from '../../pilot.mjs';
import { signedInfo } from '../../research/nip47/adapter.mjs';
import { serviceReference } from '../../research/nip47/pairing-reference.mjs';
import { startKhatru } from '../../research/public-relay/local-khatru.mjs';
import { child } from './verify.mjs';

const scope = 'dotnet-service-enrollment';
const issuer = generateKeyPairSync('ml-dsa-65'), first = disposablePeer(), replacement = disposablePeer();
const second = { ...replacement, secret: first.secret, pin: { ...replacement.pin, pubkey: first.pin.pubkey } };
const storeKey = randomBytes(32), slot = randomBytes(32).toString('hex');
const dir = mkdtempSync(join(tmpdir(), 'dotnet-nwc-enrollment-')), dbPath = join(dir, 'service.sqlite');
const snapshot = join(dir, 'candidate.json'), floor = join(dir, 'external-checkpoint.json'), backup = join(dir, 'generation-two.sqlite');
const policyFile = join(dir, 'local-policy.json');
const khatru = await startKhatru(), url = 'ws://' + khatru.base, pool = new SimplePool();
const reference = serviceReference(issuer.publicKey, scope, first.pin.pubkey, url);
const guardOnly = process.argv[2] === '--entry-guards';
if (process.argv.length !== (guardOnly ? 3 : 2)) throw Error('Unexpected fixture option');
// Provision the documented disposable signer format. Only the fixture and the owning .NET process handle the temporary secrets.
const callerSecret = Buffer.from(generateSecretKey()), signerFile = join(dir, 'signer.aes');
const policy = { scope, service: first.pin.pubkey, relay: url, requireProtectedGetInfo: true, allowedReference: reference,
  issuerSpki: issuer.publicKey.export({ type: 'spki', format: 'der' }).toString('base64'), checkpoint: floor, enrollmentSource: snapshot };
save(policyFile, policy);
const header = Buffer.from('NBKS0001'), nonce = randomBytes(12), material = randomBytes(128);
try {
  callerSecret.copy(material, 0);
  const cipher = createCipheriv('aes-256-gcm', storeKey, nonce);
  cipher.setAAD(Buffer.concat([header, Buffer.from(slot, 'hex')]));
  const wrapped = Buffer.concat([cipher.update(material), cipher.final()]);
  writeFileSync(signerFile, Buffer.concat([header, nonce, wrapped, cipher.getAuthTag()]), { flag: 'wx', mode: 0o600 });
} finally { material.fill(0); }
const time = Math.floor(Date.now() / 1000), expires = time + 80;
const offer = (service, when) => signedInfo(service, { relay: url, scope, createdAt: when, expiry: expires,
  offerMode: 'service', tags: [['encryption', 'nip44_v2']] });
const oldOffer = offer(first, time - 4), newOffer = offer(second, time - 2);
const requests = [], rows = [], pids = new Set();
let store = new EnrollmentStore(dbPath, issuer.publicKey, scope), receiver = first, caller, bundle, pending, failure, sub, revokeDuringReply = false;

function save(path, value) {
  const temp = path + '.next';
  writeFileSync(temp, JSON.stringify(value), { flag: 'wx', mode: 0o600 });
  renameSync(temp, path);
}
function exportSnapshot(database) {
  const sql = new DatabaseSync(database, { readOnly: true });
  try {
    const rows = sql.prepare('SELECT record,proof FROM enrollment WHERE scope=? AND peer=?').all(scope, first.pin.pubkey);
    assert.equal(rows.length, 1);
    save(snapshot, { record: JSON.parse(rows[0].record), proof: rows[0].proof });
  } finally { sql.close(); }
}
function update(service, gen, revoked = false) {
  const entry = issueEnrollment(issuer.privateKey, scope, service.pin, gen, time - 10, time + 180, revoked);
  store.apply(entry);
  exportSnapshot(dbPath);
  save(floor, [entry]); // Independently delivered, exact current roster for this single-service scope.
  return entry;
}
async function query(name, wanted, publications, generation, changeConfig, externalPolicy = true) {
  const initial = !caller, count = requests.length;
  const args = ['--stored-signer', 'open', signerFile, slot];
  if (externalPolicy) args.push('--pairing-policy', policyFile);
  const client = child(false, args);
  try {
    client.proc.stdin.write(storeKey);
    const pub = await client.row();
    if (initial) {
      bundle = pub;
      caller = { pubkey: pub.pubkey, kem: Buffer.from(pub.kem, 'base64'),
        signing: createPublicKey({ key: Buffer.from(pub.signingSpki, 'base64'), format: 'der', type: 'spki' }) };
    } else assert.deepEqual(pub, bundle);
    assert.equal(pids.has(client.proc.pid), false);
    pids.add(client.proc.pid);
    assert.equal(pub.pubkey, getPublicKey(callerSecret));
    const config = { pairingRecord: { Pubkey: pub.pubkey, Wallet: 'loopback data-contract fixture',
      Secret: callerSecret.toString('hex'), PairingUri: 'nostr+walletconnect://' + first.pin.pubkey +
        '?relay=' + encodeURIComponent(url) + '&secret=' + callerSecret.toString('hex'),
      PairingQrCodeUrl: 'fixture-qr-redaction-sentinel', PqCapabilityRef: reference } };
    changeConfig?.(config);
    const packet = Buffer.from(JSON.stringify(config) + '\n');
    client.proc.stdin.end(packet, () => packet.fill(0));
    const response = await client.row();
    assert.deepEqual(await client.done, [wanted ? 0 : 1, null]);
    if (pending) await pending;
    if (failure) throw failure;
    assert.equal(response.accepted, wanted, name);
    assert.equal(requests.length - count, publications, name);
    if (wanted) {
      assert.equal(response.generation, generation);
      assert.equal(response.request, requests.at(-1));
      assert.deepEqual(response.result.methods, ['get_info']);
    } else {
      assert.ok(!Object.hasOwn(response, 'result'));
      if (guardOnly) assert.equal(response.stage, 'pairing');
    }
    rows.push({ name, accepted: wanted, requestPublications: publications, stage: response.stage, generation: response.generation,
      requestId: publications ? requests.at(-1) : undefined, replyId: response.reply });
  } finally {
    if (client.proc.exitCode === null && client.proc.signalCode === null) client.proc.kill();
    await client.done;
  }
}
async function respond(event) {
  assert.deepEqual(open(receiver, caller, event, 23194), { method: 'get_info', params: {} });
  requests.push(event.id);
  const response = seal(receiver, caller, 23195, { result_type: 'get_info', result: { network: 'regtest', methods: ['get_info'] } }, event.id);
  if (revokeDuringReply) { revokeDuringReply = false; update(receiver, 3, true); }
  await Promise.all(pool.publish([url], response));
}
try {
  const ready = Promise.withResolvers();
  sub = pool.subscribe([url], { kinds: [23194] }, { oneose: ready.resolve, onevent(event) {
    pending = respond(event).catch(e => { failure = e; });
  } });
  await ready.promise;
  update(first, 1);
  await Promise.all(pool.publish([url], oldOffer));
  if (guardOnly) {
    const cutoff = JSON.parse(execFileSync(process.env.DOTNET_HOST_PATH || 'dotnet', [publishedAssembly, '--check-offer-cutoff'],
      { encoding: 'utf8', windowsHide: true, timeout: 5000 }));
    assert.equal(cutoff.offerCutoffChecks, 5);
    await query('required-policy-missing-record-with-native-mode', false, 0, null, cfg => {
      delete cfg.pairingRecord; cfg.mode = 'native'; cfg.service = first.pin.pubkey; cfg.relay = url;
    });
    await query('record-missing-local-policy', false, 0, null, undefined, false);
    await query('external-required-policy-with-all-managed-inputs-removed', false, 0, null, cfg => {
      delete cfg.pairingRecord; cfg.service = first.pin.pubkey; cfg.relay = url;
    });
    await query('incoming-policy-cannot-weaken-external-policy', false, 0, null, cfg => {
      cfg.localPolicy = { ...policy, requireProtectedGetInfo: false }; delete cfg.pairingRecord.PqCapabilityRef;
    });
    await query('fixture-label-under-external-policy', false, 0, null, cfg => {
      delete cfg.pairingRecord; cfg.syntheticPairingCase = 'model-valid'; cfg.modelReference = reference;
    });
    await query('input-selects-enrollment-file', false, 0, null, cfg => { cfg.enrollment = snapshot; });
    await query('required-policy-missing-stored-reference', false, 0, null, cfg => { delete cfg.pairingRecord.PqCapabilityRef; });
    await query('required-policy-explicit-native-mode', false, 0, null, cfg => { cfg.mode = 'native'; });
    await query('conflicting-redundant-service-target', false, 0, null, cfg => { cfg.service = replacement.pin.pubkey; });
    await query('record-missing-legacy-field', false, 0, null, cfg => { delete cfg.pairingRecord.Wallet; });
    console.log(JSON.stringify({ observedUTC: new Date().toISOString(), ...cutoff, rows }, null, 2));
  } else {
  await query('generation-one', true, 1, 1);
  const active = update(second, 2);
  store.close(); store = null;
  copyFileSync(dbPath, backup);
  store = EnrollmentStore.reopenAtCheckpoint(dbPath, issuer.publicKey, scope, [active]);
  await query('rotated-keys-unexpired-original-offer', false, 0);
  receiver = second;
  await Promise.all(pool.publish([url], newOffer));
  await query('generation-two', true, 1, 2);
  const alternate = issueEnrollment(issuer.privateKey, scope, first.pin, 2, time - 10, time + 180);
  save(snapshot, alternate);
  await query('same-generation-different-signed-keys', false, 0);
  exportSnapshot(dbPath);
  revokeDuringReply = true;
  await query('revocation-after-publication-withholds-reply', false, 1);
  await query('known-revocation-unexpired-successor-offer', false, 0);
  // Reopen the actual older SQLite backup; the current externally provisioned roster stays at generation three.
  exportSnapshot(backup);
  await query('fresh-process-restored-active-database', false, 0);
  save(floor, []);
  await query('fresh-process-missing-trusted-service', false, 0);
  assert.ok(Math.floor(Date.now()/1000) < expires);
  assert.equal(serviceReference(issuer.publicKey, scope, second.pin.pubkey, url), reference);
  console.log(JSON.stringify({ observedUTC: new Date().toISOString(), rows, freshDotnetProcesses: pids.size,
    entryPoint: 'serialized-pairing-record',
    sameClientKeyBundle: true, sameClassicalService: true, samePairingReference: true, bothOffersUnexpired: true,
    oldOfferId: oldOffer.id, successorOfferId: newOffer.id }, null, 2));
  }
} finally {
  sub?.close(); pool.close([url]); await khatru.stop(); store?.close(); storeKey.fill(0); callerSecret.fill(0);
  for (const name of readdirSync(dir)) rmSync(join(dir, name));
  rmdirSync(dir);
}
