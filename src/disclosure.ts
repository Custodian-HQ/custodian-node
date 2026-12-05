// Disclosure keys and opening, receiver side. The browser seals; the business opens.
import crypto from 'node:crypto';
import { setupReceiver, xwing } from './hpke.js';

export const SUITE_HYBRID = 'cdv1-xwing-hkdf256-aes256gcm';
export type Suite = typeof SUITE_HYBRID;

const AES_256_GCM = 2;
const COMMIT_LABEL = Buffer.from('cdv/v1/commit');
const COMMIT_SIZE = 32;

function requireSuite(suite: Suite): void {
  if (suite !== SUITE_HYBRID) throw new Error(`unknown suite ${String(suite)}`);
}

export interface DisclosureKey {
  suite: Suite;
  /** The 32-byte seed. Keep it secret. */
  privateKey: Buffer;
  publicKey: Buffer;
}

export function generateKey(): DisclosureKey {
  const privateKey = xwing.generateSeed();
  return { suite: SUITE_HYBRID, privateKey, publicKey: xwing.publicKey(privateKey) };
}

/** The public key that belongs to a private key (the seed). */
export function publicKeyOf(suite: Suite, privateKey: Buffer): Buffer {
  requireSuite(suite);
  return xwing.publicKey(privateKey);
}

export interface Sealed {
  enc: Buffer;
  info: Buffer;
  aad: Buffer;
  ciphertext: Buffer;
  commit: Buffer;
}

/** Opens one sealed message. The key commitment is compared in constant time before anything is decrypted. */
export function open(suite: Suite, privateKey: Buffer, sealed: Sealed): Buffer {
  requireSuite(suite);
  const receiver = setupReceiver(xwing, AES_256_GCM, privateKey, sealed.enc, sealed.info);
  const expected = receiver.export(COMMIT_LABEL, COMMIT_SIZE);
  try {
    if (sealed.commit.length !== COMMIT_SIZE || !crypto.timingSafeEqual(expected, sealed.commit)) {
      throw new Error('key commitment does not match');
    }
    return receiver.open(sealed.aad, sealed.ciphertext);
  } finally {
    expected.fill(0);
    receiver.wipe();
  }
}

/**
 * The fingerprint of a disclosure public key: SHA-256 over the label "cdv/v1/dkfp", the suite name and the raw public key, each
 * followed by a zero byte, as 64 lowercase hexadecimal characters. Keep it in your app config and send it as
 * `disclosure_key_fingerprint`. It is not a secret.
 */
export function fingerprint(suite: Suite, publicKey: Buffer): string {
  requireSuite(suite);
  return crypto
    .createHash('sha256')
    .update(Buffer.concat([Buffer.from('cdv/v1/dkfp'), Buffer.from([0]), Buffer.from(suite), Buffer.from([0]), publicKey]))
    .digest('hex');
}
