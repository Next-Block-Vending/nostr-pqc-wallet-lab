import { createHash, createPublicKey, sign, verify } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

// Out-of-band operator root and relay scope are provisioned locally, independently of relay events.
// This experimental record rotates the two PQ keys bound to an existing Nostr public key.
const format = 'nextblock-pilot-enrollment-v1';
const maxTerm = 30 * 24 * 3600;
function exportSpki(key) { return key.export({ format: 'der', type: 'spki' }).toString('base64'); }
function canonicalBase64(value, length) {
  if (typeof value !== 'string' || value.length !== 4 * Math.ceil(length / 3)) throw Error('Unexpected key encoding');
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length !== length || bytes.toString('base64') !== value) throw Error('Invalid base64');
  return bytes;
}
export function issueEnrollment(rootSecret, scope, peerPin, generation, start, end, revoked = false) {
  const record = [format, scope, peerPin.pubkey, generation, start, end, revoked ? 'revoked' : 'active',
    revoked ? '' : exportSpki(peerPin.signing), revoked ? '' : Buffer.from(peerPin.kem).toString('base64')];
  const proof = sign(null, Buffer.from(JSON.stringify(record)), rootSecret).toString('base64');
  return { record, proof };
}

export class EnrollmentStore {
  #db; #root; #scope;
  constructor(path, rootPublic, scope) {
    if (rootPublic.type !== 'public' || rootPublic.asymmetricKeyType !== 'ml-dsa-65' || !scope) throw Error('Invalid trust anchor');
    this.#root = rootPublic; this.#scope = scope;
    this.#db = new DatabaseSync(path);
    this.#db.exec('PRAGMA busy_timeout=3000; CREATE TABLE IF NOT EXISTS enrollment (scope TEXT, root TEXT, peer TEXT, generation INTEGER, record TEXT NOT NULL, proof TEXT NOT NULL, PRIMARY KEY(scope,root,peer))');
    this.#db.exec('CREATE TABLE IF NOT EXISTS enrollment_clock (scope TEXT, root TEXT, last_seen INTEGER NOT NULL, PRIMARY KEY(scope,root))');
  }
  // Use at restore time with a complete, current roster obtained over a trusted
  // independent route. An empty list is valid only for an empty scope.
  static reopenAtCheckpoint(path, rootPublic, scope, trustedRoster) {
    const store = new EnrollmentStore(path, rootPublic, scope);
    try {
      if (!Array.isArray(trustedRoster)) throw Error('Trusted roster required');
      const expected = new Map();
      for (const entry of trustedRoster) {
        store.#validate(entry);
        const peer = entry.record[2];
        if (expected.has(peer)) throw Error('Duplicate checkpoint identity');
        expected.set(peer, JSON.stringify(entry.record));
      }
      const rows = store.#db.prepare('SELECT peer,generation,record,proof FROM enrollment WHERE scope=? AND root=?')
        .all(scope, store.#fingerprint);
      if (rows.length !== expected.size) throw Error('Checkpoint roster differs from stored roster');
      for (const row of rows) {
        const record = JSON.parse(row.record);
        store.#validate({ record, proof: row.proof });
        if (row.record !== expected.get(row.peer) || row.generation !== record[3])
          throw Error('Checkpoint record differs from stored record');
      }
      return store;
    } catch (error) {
      store.close();
      throw error;
    }
  }
  get #fingerprint() { return createHash('sha256').update(exportSpki(this.#root)).digest('hex'); }
  get issuerPublicKey() { return this.#root; }
  #observedTime(now) {
    if (!Number.isSafeInteger(now) || now < 0) throw Error('Invalid clock');
    return this.#db.prepare(`INSERT INTO enrollment_clock VALUES (?, ?, ?)
      ON CONFLICT(scope,root) DO UPDATE SET last_seen=MAX(last_seen,excluded.last_seen)
      RETURNING last_seen`).get(this.#scope, this.#fingerprint, now).last_seen;
  }
  #validate({ record, proof }) {
    if (!Array.isArray(record) || record.length !== 9) throw Error('Invalid enrollment shape');
    const [domain, scope, peer, generation, start, end, status, spki, kem] = record;
    if (domain !== format || scope !== this.#scope || typeof peer !== 'string' || !/^[0-9a-f]{64}$/.test(peer) ||
        ![generation, start, end].every(Number.isSafeInteger) || generation < 1 || start < 0 ||
        end <= start || end - start > maxTerm || !['active', 'revoked'].includes(status)) throw Error('Invalid enrollment fields');
    if (typeof spki !== 'string' || spki.length > 4096 || typeof kem !== 'string' || kem.length > 2200) throw Error('Invalid enrollment keys');
    const bytes = Buffer.from(JSON.stringify(record));
    if (!verify(null, bytes, this.#root, canonicalBase64(proof, 3309))) throw Error('Invalid operator signature');
    if (status === 'revoked') {
      if (spki || kem) throw Error('Unexpected revoked keys');
      return null;
    }
    const signing = createPublicKey({ key: Buffer.from(spki, 'base64'), type: 'spki', format: 'der' });
    if (signing.asymmetricKeyType !== 'ml-dsa-65' || exportSpki(signing) !== spki) throw Error('Invalid signing pin');
    return { pubkey: peer, signing, kem: canonicalBase64(kem, 1568) };
  }
  apply(enrollment, now = Math.floor(Date.now() / 1000)) {
    this.#validate(enrollment);
    now = this.#observedTime(now);
    const [,, peer, generation, start, end] = enrollment.record;
    if (now < start || now >= end) throw Error('Enrollment outside validity window');
    const result = this.#db.prepare(`INSERT INTO enrollment VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(scope,root,peer) DO UPDATE SET generation=excluded.generation, record=excluded.record, proof=excluded.proof
      WHERE excluded.generation > enrollment.generation OR
        (excluded.generation = enrollment.generation AND excluded.record = enrollment.record)`).run(this.#scope, this.#fingerprint, peer, generation,
        JSON.stringify(enrollment.record), enrollment.proof);
    if (!result.changes) throw Error('Enrollment generation already seen or superseded');
  }
  resolveWithEvidence(peer, now = Math.floor(Date.now() / 1000)) {
    now = this.#observedTime(now);
    const row = this.#db.prepare('SELECT generation,record,proof FROM enrollment WHERE scope=? AND root=? AND peer=?')
      .get(this.#scope, this.#fingerprint, peer);
    if (!row) throw Error('Unknown peer');
    const record = JSON.parse(row.record);
    const pin = this.#validate({ record, proof: row.proof });
    if (!pin || record[2] !== peer || record[3] !== row.generation || now < record[4] || now >= record[5]) throw Error('Inactive peer');
    return { pin, enrollment: { record, proof: row.proof }, observedAt: now };
  }
  resolve(peer, now = Math.floor(Date.now() / 1000)) {
    return this.resolveWithEvidence(peer, now).pin;
  }
  close() { this.#db.close(); }
}
