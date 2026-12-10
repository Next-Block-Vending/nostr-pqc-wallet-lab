import { generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { classifyEnvelope, decryptPq, derivePqKeys, encryptPq } from '@nostr-wot/pq';
import { finalizeEvent, generateSecretKey, getPublicKey, nip44, verifyEvent } from 'nostr-tools';

// Experimental wire profile. Both sides explicitly opt into this profile.
export const profile = 'nextblock-pilot-v1';
const hexId = /^[0-9a-f]{64}$/;
const signatureBytes = 3309; // FIPS 204, ML-DSA-65
const eventBudget = 32768; // Fixture budget for the serialized event and both signatures.

function checkSize(event) {
  if (Buffer.byteLength(JSON.stringify(event)) > eventBudget) throw Error('Event exceeds development relay budget');
}

export function disposablePeer() {
  const secret = generateSecretKey();
  const { kem } = derivePqKeys(randomBytes(64));
  const signing = generateKeyPairSync('ml-dsa-65');
  return {
    secret, kemSecret: kem.secretKey, signingSecret: signing.privateKey,
    pin: { pubkey: getPublicKey(secret), kem: kem.publicKey, signing: signing.publicKey },
  };
}

function transcript(event, tags) {
  return Buffer.from(JSON.stringify([profile, event.pubkey, event.created_at, event.kind, tags, event.content]));
}

function tagsFor(kind, recipient, replyTo) {
  if (kind !== 23194 && kind !== 23195) throw Error('Unsupported pilot kind');
  const tags = [['p', recipient], ['encryption', profile]];
  if (kind === 23195) {
    if (typeof replyTo !== 'string' || !hexId.test(replyTo)) throw Error('Missing request ID');
    tags.push(['e', replyTo]);
  } else if (replyTo !== undefined) throw Error('Unexpected request ID');
  return tags;
}

export function seal(sender, recipientPin, kind, payload, replyTo) {
  const parties = { sender: sender.pin.pubkey, recipient: recipientPin.pubkey };
  const conversation = nip44.v2.utils.getConversationKey(sender.secret, parties.recipient);
  const content = encryptPq(JSON.stringify(payload), recipientPin.kem, conversation, parties);
  const tags = tagsFor(kind, parties.recipient, replyTo);
  const event = { pubkey: parties.sender, created_at: Math.floor(Date.now() / 1000), kind, tags, content };
  const signature = sign(null, transcript(event, tags), sender.signingSecret);
  const result = finalizeEvent({ ...event, tags: [...tags, ['pq-sig', signature.toString('base64')]] }, sender.secret);
  checkSize(result);
  return result;
}

// A relay can apply this admission check without possessing either peer's private keys.
// senderPin must come from an authenticated registry external to the event itself.
export function verifyEnvelope(senderPin, recipientPubkey, wireEvent, expectedKind, replyTo) {
  // Verify a fresh, wire-equivalent object. nostr-tools caches verification on objects.
  const event = JSON.parse(JSON.stringify(wireEvent));
  checkSize(event);
  if (event.kind !== expectedKind || event.pubkey !== senderPin.pubkey || !verifyEvent(event)) {
    throw Error('Invalid Nostr event or unexpected sender');
  }
  const tags = tagsFor(expectedKind, recipientPubkey, replyTo);
  if (event.tags.length !== tags.length + 1 || JSON.stringify(event.tags.slice(0, -1)) !== JSON.stringify(tags)) {
    throw Error('Unexpected recipient, request binding or encryption profile');
  }
  const proof = event.tags.at(-1);
  if (proof.length !== 2 || proof[0] !== 'pq-sig' || typeof proof[1] !== 'string') throw Error('Missing PQ signature');
  const signature = Buffer.from(proof[1], 'base64');
  if (signature.length !== signatureBytes || signature.toString('base64') !== proof[1] ||
      !verify(null, transcript(event, tags), senderPin.signing, signature)) throw Error('Invalid PQ signature');
  if (classifyEnvelope(event.content) !== 'pq') throw Error('Expected hybrid encryption');
  return event;
}

export function open(recipient, senderPin, wireEvent, expectedKind, replyTo) {
  const event = verifyEnvelope(senderPin, recipient.pin.pubkey, wireEvent, expectedKind, replyTo);
  const parties = { sender: senderPin.pubkey, recipient: recipient.pin.pubkey };
  const conversation = nip44.v2.utils.getConversationKey(recipient.secret, parties.sender);
  return JSON.parse(decryptPq(event.content, recipient.kemSecret, conversation, parties));
}
