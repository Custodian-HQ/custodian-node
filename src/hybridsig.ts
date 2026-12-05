// Hybrid signature check: Ed25519 and ML-DSA-65 over the same bytes. Both must verify. Any other algorithm id is refused.
import crypto from 'node:crypto';

export const ALG_ED25519_MLDSA65 = 0x01;
export const PUBLIC_KEY_SIZE = 1985;
export const SIGNATURE_SIZE = 3374;
const ED25519_KEY = 32;
const ED25519_SIG = 64;
const MLDSA_CONTEXT = Buffer.from('cdv/v1/hybrid-sig');
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
const SEPARATOR = Buffer.from([0]);

const NODE_HINT = 'use Node 24.15 or later';

/** Checks once that this Node does ML-DSA and honours its context (24.7 and older ignore it without a word); otherwise throws a plain Error. */
let mlDsaChecked = false;
function requireMlDsa(): void {
  if (mlDsaChecked) return;
  let works: boolean;
  try {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
    const data = Buffer.from('check');
    const signature = crypto.sign(null, data, { key: privateKey, context: MLDSA_CONTEXT });
    works = crypto.verify(null, data, { key: publicKey, context: MLDSA_CONTEXT }, signature) && !crypto.verify(null, data, publicKey, signature);
  } catch (cause) {
    throw new Error(`custodian: this Node cannot do ML-DSA; ${NODE_HINT}`, { cause });
  }
  if (!works) throw new Error(`custodian: this Node ignores the ML-DSA context; ${NODE_HINT}`);
  mlDsaChecked = true;
}

/** A fault in the signing key itself, not in a signature: `algorithm` for another id, `key` for anything else. */
export class SignKeyError extends Error {
  constructor(readonly kind: 'key' | 'algorithm') {
    super(kind === 'algorithm' ? 'the signing key uses an unsupported algorithm: only Ed25519 + ML-DSA-65 is supported' : 'the signing key is not valid: expected a 1,985-byte Ed25519 + ML-DSA-65 key');
    this.name = 'SignKeyError';
  }
}

/** Checks the id, the exact length and both key halves, and gives the two key objects. Throws SignKeyError, or a plain Error on a Node without ML-DSA. */
export function parseSignKey(key: Buffer): { ed: crypto.KeyObject; pq: crypto.KeyObject } {
  if (key.length === 0) throw new SignKeyError('key');
  if (key[0] !== ALG_ED25519_MLDSA65) throw new SignKeyError('algorithm');
  if (key.length !== PUBLIC_KEY_SIZE) throw new SignKeyError('key');
  requireMlDsa();
  try {
    return {
      ed: crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, key.subarray(1, 1 + ED25519_KEY)]), format: 'der', type: 'spki' }),
      pq: crypto.createPublicKey({ key: key.subarray(1 + ED25519_KEY), format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' }),
    };
  } catch {
    throw new SignKeyError('key');
  }
}

/** True only if both halves verify. Throws SignKeyError for a bad key. `statement` is the CBOR; the signed bytes are `label 0x00 algid 0x00 statement`. */
export function verifyHybrid(publicKey: Buffer, label: Buffer, statement: Buffer, signature: Buffer): boolean {
  const { ed, pq } = parseSignKey(publicKey);
  if (signature.length !== SIGNATURE_SIZE || signature[0] !== ALG_ED25519_MLDSA65) return false;
  const message = Buffer.concat([label, SEPARATOR, Buffer.from([ALG_ED25519_MLDSA65]), SEPARATOR, statement]);
  // Both halves always run, so the time does not tell which one failed.
  const edOk = attempt(() => crypto.verify(null, message, ed, signature.subarray(1, 1 + ED25519_SIG)));
  const pqOk = attempt(() => crypto.verify(null, message, { key: pq, context: MLDSA_CONTEXT }, signature.subarray(1 + ED25519_SIG)));
  return edOk && pqOk;
}

/** A half that cannot be checked counts as a failed signature. */
function attempt(check: () => boolean): boolean {
  try {
    return check();
  } catch {
    return false;
  }
}
