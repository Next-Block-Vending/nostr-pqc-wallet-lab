import { createHash, sign, verify } from 'node:crypto';
import { finalizeEvent, verifyEvent } from 'nostr-tools';
import { open, profile, seal } from '../../pilot.mjs';
import { verifyServiceReference } from './pairing-reference.mjs';

const tag = 'nextblock-nwc-cap';
const domain = 'nextblock-nwc-get-info-offer-v1';
const serviceTag = 'nextblock-nwc-service-cap';
const serviceDomain = 'nextblock-nwc-get-info-service-offer-v1';
const maxLifetime = 120;
const seconds = () => Math.floor(Date.now() / 1000);
function transcript(e, tags, binding, relay, scope, expiry, signatureDomain) {
  return Buffer.from(JSON.stringify([signatureDomain,profile,scope,relay,binding,expiry,e.pubkey,e.kind,e.created_at,tags,e.content]));
}
const kemHash = pin => createHash('sha256').update(pin.kem).digest('hex');

// An experimental side tag leaves standard NIP-47 encryption tokens available for ordinary clients.
export function signedInfo(service, { client, relay, scope, tags, content = 'get_info', createdAt = seconds(), expiry = createdAt + 90, offerMode = 'paired' }) {
  if (!['paired','service'].includes(offerMode)) throw Error('Unknown capability mode');
  if (tags.some(t=>t[0]===tag || t[0]===serviceTag)) throw Error('Duplicate offer tag');
  const shared = offerMode === 'service';
  if (!shared && !/^[0-9a-f]{64}$/.test(client)) throw Error('Paired offer requires a client public key');
  const binding = shared ? kemHash(service.pin) : client;
  const e = { pubkey:service.pin.pubkey, kind:13194, created_at:createdAt, content };
  const sig = sign(null,transcript(e,tags,binding,relay,scope,expiry,shared ? serviceDomain : domain),service.signingSecret).toString('base64');
  return finalizeEvent({...e,tags:[...tags,[shared ? serviceTag : tag,profile,scope,relay,binding,String(expiry),sig]]},service.secret);
}

function validateOffer(wire, pin, client, relay, scope, time, offerMode) {
  if (!['paired','service'].includes(offerMode)) throw Error('Unknown capability mode');
  const shared = offerMode === 'service';
  const binding = shared ? kemHash(pin) : client;
  const e=JSON.parse(JSON.stringify(wire));
  if (!verifyEvent(e) || e.kind!==13194 || e.pubkey!==pin.pubkey || !e.content.split(' ').includes('get_info'))
    throw Error('Invalid service advertisement or unavailable get_info');
  const found=e.tags.filter(t=>t[0]===tag || t[0]===serviceTag), proof=e.tags.at(-1);
  if(found.length!==1 || found[0]!==proof || proof[0] !== (shared ? serviceTag : tag) || proof.length!==7 || proof[1]!==profile ||
    proof[2]!==scope || proof[3]!==relay || proof[4]!==binding) throw Error('Required PQ capability is absent or mismatched');
  const expiry=Number(proof[5]);
  if(!Number.isSafeInteger(expiry) || String(expiry)!==proof[5] || e.created_at>time || expiry<=time ||
    expiry<=e.created_at || expiry-e.created_at>maxLifetime) throw Error('PQ capability is outside its validity window');
  const sig=Buffer.from(proof[6],'base64');
  if(pin.signing.asymmetricKeyType!=='ml-dsa-65' || sig.length!==3309 || sig.toString('base64')!==proof[6] ||
    !verify(null,transcript(e,e.tags.slice(0,-1),binding,relay,scope,expiry,shared ? serviceDomain : domain),pin.signing,sig)) throw Error('Required PQ capability proof is invalid');
}

function listenOne(pool, relay, filter) {
  let sub, timer, rejectResult;
  const result = new Promise((resolve,reject) => {
    rejectResult=reject;
    timer=setTimeout(()=>{sub.close();reject(Error('Local relay subscription timed out'));},4000);
    sub=pool.subscribe([relay],filter,{onevent:event=>{clearTimeout(timer);sub.close();resolve(event);}});
  });
  // Cancellation after a publish failure also closes and settles the pending response.
  result.catch(()=>{});
  return {result,close(){clearTimeout(timer);sub.close();rejectResult(Error('Closed'));}};
}

export function getInfoPqStrict(sdk, caller, servicePin, scope, offerMode = 'paired', { discovery = 'two-fetch' } = {}) {
  return requestInfo(sdk, caller, servicePin, scope, offerMode, () => {}, discovery);
}

export async function getInfoPqEnrolled(sdk, caller, enrollmentStore, scope, { discovery = 'two-fetch' } = {}) {
  const current = () => enrollmentStore.resolveWithEvidence(sdk.walletPubkey);
  const initial = current();
  const record = JSON.stringify(initial.enrollment.record);
  if (initial.enrollment.record[1] !== scope) throw Error('Enrollment scope differs from the pairing');
  function requireSameEnrollment() {
    if (JSON.stringify(current().enrollment.record) !== record) throw Error('Service enrollment changed');
  }
  return requestInfo(sdk, caller, initial.pin, scope, 'service', requireSameEnrollment, discovery);
}

export async function getInfoPqBoundPairing(sdk, caller, store, scope, references, options) {
  verifyServiceReference(sdk, store, scope, references);
  return getInfoPqEnrolled(sdk, caller, store, scope, options);
}

async function requestInfo(sdk, caller, servicePin, scope, offerMode, requireSameEnrollment, discovery) {
  if (discovery !== 'two-fetch' && discovery !== 'single-fetch') throw Error('Unknown protected discovery mode');
  if (sdk.relayUrls.length!==1 || sdk.walletPubkey!==servicePin.pubkey || await sdk.getPublicKey()!==caller.pin.pubkey)
    throw Error('SDK configuration does not match independently supplied peers');
  const [relay]=sdk.relayUrls;
  const url=new URL(relay);
  if (url.protocol!=='ws:' || url.hostname!=='127.0.0.1') throw Error('Wallet fixture accepts loopback only');
  if (discovery === 'two-fetch') {
    const info=await sdk.getWalletServiceInfo();
    if(!info.capabilities.includes('get_info')) throw Error('Service did not advertise get_info');
  }
  // This fresh signed event supplies both the ordinary get_info capability and the experimental offer proof.
  const raw=listenOne(sdk.pool,relay,{kinds:[13194],authors:[servicePin.pubkey],limit:1});
  try { validateOffer(await raw.result,servicePin,caller.pin.pubkey,relay,scope,seconds(),offerMode); } finally {raw.close();}
  const request=seal(caller,servicePin,23194,{method:'get_info',params:{}});
  const answers=listenOne(sdk.pool,relay,{kinds:[23195],authors:[servicePin.pubkey],'#e':[request.id],'#p':[caller.pin.pubkey]});
  try {
    requireSameEnrollment();
    await Promise.all(sdk.pool.publish([relay],request));
    const reply = await answers.result;
    requireSameEnrollment();
    const answer=open(caller,servicePin,reply,23195,request.id);
    if (answer.result_type!=='get_info' || answer.error!==null || !Array.isArray(answer.result?.methods) || !answer.result.methods.includes('get_info'))
      throw Error('Invalid dummy get_info response');
    return answer.result;
  } finally { answers.close(); }
}
