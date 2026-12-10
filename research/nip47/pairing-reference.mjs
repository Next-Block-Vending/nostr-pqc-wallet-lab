import { createHash } from 'node:crypto';
import { profile } from '../../pilot.mjs';

// This digest identifies a trusted pairing policy. It is public and conveys no authority by itself.
export function serviceReference(issuer, scope, service, relay) {
  if (issuer.type !== 'public' || issuer.asymmetricKeyType !== 'ml-dsa-65' ||
      typeof scope !== 'string' || !scope || !/^[0-9a-f]{64}$/.test(service)) throw Error('Invalid reference inputs');
  const audience = new URL(relay);
  if ((audience.protocol !== 'wss:' && !(audience.protocol === 'ws:' && audience.hostname === '127.0.0.1')) ||
      audience.username || audience.password || audience.hash) throw Error('Invalid reference audience');
  const issuerSpki = issuer.export({ type: 'spki', format: 'der' }).toString('base64');
  const statement = ['nextblock-nwc-pairing-reference-v1', profile, scope, service, relay, issuerSpki];
  return createHash('sha256').update(JSON.stringify(statement), 'utf8').digest('hex');
}

export function verifyServiceReference(sdk, store, scope, references) {
  if (sdk.relayUrls.length !== 1) throw Error('One pairing audience required');
  const actual = serviceReference(store.issuerPublicKey, scope, sdk.walletPubkey, sdk.relayUrls[0]);
  if (actual !== references?.trusted || actual !== references?.stored)
    throw Error('Required pairing reference is absent or mismatched');
}
