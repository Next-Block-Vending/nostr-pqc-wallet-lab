import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createECDH, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { nativeAssembly, publishedAssembly } from '../fixture-build.mjs';
import { SimplePool, finalizeEvent, nip04, verifyEvent } from 'nostr-tools';
import { disposablePeer, open, profile, seal } from '../../pilot.mjs';
import { issueEnrollment } from '../../enrollment.mjs';
import { NWCClient } from '../../research/nip47/alby.mjs';
import { getInfoPqStrict, signedInfo } from '../../research/nip47/adapter.mjs';
import { startKhatru } from '../../research/public-relay/local-khatru.mjs';
import { serviceReference } from '../../research/nip47/pairing-reference.mjs';

const scope = 'published-dotnet-get-info';
const result = { alias: 'Disposable loopback', color: '#336699', network: 'regtest', block_height: 0, block_hash: '0'.repeat(64),
  pubkey: createECDH('secp256k1').generateKeys('hex', 'compressed'), methods: ['get_info'] };
const spki = key => key.export({ format: 'der', type: 'spki' }).toString('base64');

export function child(nativeOnly, args = []) {
  const proc = spawn(process.env.DOTNET_HOST_PATH || 'dotnet', [nativeOnly ? nativeAssembly : publishedAssembly, ...args], { windowsHide: true, timeout: 18000, stdio: ['pipe', 'pipe', 'pipe'] });
  const done = once(proc, 'close');
  const rows = createInterface({ input: proc.stdout, crlfDelay: Infinity })[Symbol.asyncIterator]();
  let stderr = '';
  proc.stderr.setEncoding('utf8').on('data', data => { stderr += data; });
  return { proc, done, async row() {
    const value = await rows.next();
    assert.equal(value.done, false, stderr || 'Expected .NET client output');
    assert.ok(!/nostr\+walletconnect:|fixture-qr-redaction-sentinel|"Secret"|"PairingUri"|"PairingQrCodeUrl"/i.test(value.value),
      'Client output contained a prohibited pairing field');
    return JSON.parse(value.value);
  } };
}

export async function run(name) {
  const khatru = await startKhatru(), url = 'ws://' + khatru.base, pool = new SimplePool();
  const nativeOnly = name === 'nuget-only-control';
  const dotnet = child(nativeOnly), service = disposablePeer(), other = disposablePeer(), alby = disposablePeer();
  let sub, sdk;
  const seen = [], errors = [], publications = [];
  try {
    const pub = await dotnet.row();
    assert.ok(pub.pubkey, 'Package could not create a local client identity: ' + JSON.stringify(pub));
    const local = nativeOnly ? { pubkey: pub.pubkey } : { pubkey: pub.pubkey, kem: Buffer.from(pub.kem, 'base64'),
      signing: createPublicKey({ key: Buffer.from(pub.signingSpki, 'base64'), type: 'spki', format: 'der' }) };
    const trusted = { scheme: profile, service: service.pin.pubkey, relay: url, scope, signingSpki: spki(service.pin.signing),
      kem: Buffer.from(service.pin.kem).toString('base64') };
    const config = { relay: url, service: service.pin.pubkey };
    const baseline = nativeOnly || name === 'default-nip04' || name === 'default-nip44-only' || name === 'model-legacy';
    const concurrent = name === 'shared-dotnet-and-alby';
    if (!baseline) Object.assign(config, { mode: 'service-pq', pairing: { ...trusted } });
    if (name === 'wrong-service') config.pairing.service = other.pin.pubkey;
    if (name === 'wrong-signing') config.pairing.signingSpki = spki(other.pin.signing);
    if (name === 'wrong-kem') config.pairing.kem = Buffer.from(other.pin.kem).toString('base64');
    if (name === 'wrong-scheme') config.pairing.scheme = 'nip04';
    if (name === 'wrong-scope') config.pairing.scope += '-other';
    if (name.startsWith('model-')) {
      const issuer = generateKeyPairSync('ml-dsa-65');
      const reference = serviceReference(issuer.publicKey, scope, service.pin.pubkey, url);
      const time = Math.floor(Date.now()/1000);
      const signed = issueEnrollment(issuer.privateKey, scope, service.pin, 1, time - 5, time + 120);
      config.syntheticPairingCase = name;
      config.modelReference = reference;
      config.localPolicy = { service: service.pin.pubkey, relay: url, scope, requireProtectedGetInfo: name !== 'model-legacy',
        issuerSpki: spki(issuer.publicKey), allowedReference: reference, checkpoint: [signed] };
      config.enrollment = name === 'model-bad-approval' ?
        issueEnrollment(other.signingSecret, scope, service.pin, 1, time - 5, time + 120) : signed;
      if (name === 'model-issuer') config.localPolicy.issuerSpki = spki(other.pin.signing);
      if (name === 'model-trusted-ref') config.localPolicy.allowedReference = '0'.repeat(64);
      if (name === 'model-swapped-kem') config.pairing.kem = Buffer.from(other.pin.kem).toString('base64');
      if (name === 'model-swapped-signing') config.pairing.signingSpki = spki(other.pin.signing);
    }
    const now = Math.floor(Date.now() / 1000);
    const offer = baseline || name === 'missing-capability' ? finalizeEvent({ kind: 13194, created_at: now,
      tags: [['encryption', name === 'default-nip44-only' ? 'nip44_v2' : 'nip04']], content: 'get_info' }, service.secret) :
      signedInfo(service, { offerMode: 'service', relay: url, scope, tags: [['encryption', 'nip44_v2 nip04']],
        createdAt: name === 'expired' ? now - 150 : now });
    assert.equal(JSON.stringify(offer).includes(local.pubkey), false);
    assert.equal(JSON.stringify(offer).includes(alby.pin.pubkey), false);
    await Promise.all(pool.publish([url], offer));
    async function respond(wire) {
      assert.ok(verifyEvent(wire));
      assert.equal(wire.tags.find(t => t[0] === 'p')?.[1], service.pin.pubkey);
      const caller = [local, alby.pin].find(pin => pin.pubkey === wire.pubkey);
      assert.ok(caller, 'unexpected caller');
      const protectedReq = wire.tags.some(t => t[0] === 'encryption' && t[1] === profile);
      seen.push({ id: wire.id, from: caller === local ? 'dotnet' : 'alby', scheme: protectedReq ? profile : 'nip04' });
      const plaintext = protectedReq ? open(service, caller, wire, 23194) :
        JSON.parse(await nip04.decrypt(service.secret, caller.pubkey, wire.content));
      assert.deepEqual(plaintext, { method: 'get_info', params: {} });
      const response = baseline || name === 'success-without-error-member' ? { result_type: 'get_info', result } :
        { result_type: 'get_info', error: null, result };
      const reply = protectedReq && name !== 'classical-reply' ? seal(service, caller, 23195, response, wire.id) :
        finalizeEvent({ kind: 23195, created_at: now, tags: [['p', caller.pubkey], ['e', wire.id]],
          content: await nip04.encrypt(service.secret, caller.pubkey, JSON.stringify(response)) }, service.secret);
      await Promise.all(pool.publish([url], reply));
    }
    const ready = Promise.withResolvers();
    sub = pool.subscribe([url], { kinds: [23194] }, { oneose: ready.resolve, onevent(wire) {
      publications.push(respond(wire).catch(e => { errors.push(String(e)); }));
    } });
    await ready.promise;
    let albyResult;
    if (concurrent) {
      sdk = new NWCClient({ relayUrls: [url], walletPubkey: service.pin.pubkey, secret: Buffer.from(alby.secret).toString('hex') });
      albyResult = getInfoPqStrict(sdk, alby, service.pin, scope, 'service');
      albyResult.catch(() => {});
    }
    dotnet.proc.stdin.end(JSON.stringify(config) + '\n');
    const response = await dotnet.row();
    const success = (baseline && name !== 'default-nip44-only') || concurrent || name === 'success-without-error-member' || name === 'model-valid';
    assert.equal(response.accepted, success, name + ' ' + JSON.stringify(response) + ' ' + JSON.stringify(errors));
    assert.deepEqual(await dotnet.done, [success ? 0 : 1, null]);
    if (albyResult) assert.deepEqual(await albyResult, result);
    await Promise.all(publications);
    assert.deepEqual(errors, []);
    const count = concurrent ? 2 : success || name === 'classical-reply' ? 1 : 0;
    assert.equal(seen.length, count, name);
    if (success) {
      assert.deepEqual(response.result, result);
      assert.equal(response.request, seen.find(x => x.from === 'dotnet').id);
    }
    if (count) assert.ok(seen.every(row => row.scheme === (baseline ? 'nip04' : profile)));
    return { name, accepted: response.accepted, stage: response.stage, requests: seen, serviceOfferId: offer.id, serviceOfferContainsClientIds: false,
      requestId: response.request, replyId: response.reply };
  } finally {
    if (dotnet.proc.exitCode === null && dotnet.proc.signalCode === null) dotnet.proc.kill();
    await dotnet.done; sub?.close(); sdk?.close(); pool.close([url]); await khatru.stop();
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const rows = [];
  for (const name of ['nuget-only-control', 'default-nip04', 'default-nip44-only', 'shared-dotnet-and-alby', 'success-without-error-member',
    'missing-capability', 'wrong-service', 'wrong-signing', 'wrong-kem', 'wrong-scheme', 'wrong-scope', 'expired', 'classical-reply']) rows.push(await run(name));
  console.log(JSON.stringify({ observedUTC: new Date().toISOString(), package: 'Nostr.Client 2.1.0', relay: 'NAK 0.22.3 / Khatru loopback',
    operation: 'synthetic get_info', rows }, null, 2));
}
