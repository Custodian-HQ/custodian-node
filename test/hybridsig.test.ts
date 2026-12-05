import crypto from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { ALG_ED25519_MLDSA65, PUBLIC_KEY_SIZE, SIGNATURE_SIZE, SignKeyError, verifyHybrid } from '../src/hybridsig.js';
import { EnvelopeError, openEnvelope } from '../src/index.js';
import { fixture } from './fixture.js';
import { build, hybridKeys, signHybrid } from './envelope-builder.js';

const hex = (s: string): Buffer => Buffer.from(s, 'hex');
const label = Buffer.from('cdv/v1/sig-disclosure');
const statement = Buffer.from('a0', 'hex');
const edSignature = (b: ReturnType<typeof build>): Buffer => crypto.sign(null, Buffer.concat([Buffer.from('cdv/v1/sig-disclosure'), Buffer.from([0, 1, 0]), b.statement]), b.signKeys.ed.privateKey);
const flip = (b: Buffer, at: number): Buffer => Buffer.from(b.map((x, i) => (i === at ? x ^ 1 : x)));

function codeOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof EnvelopeError ? error.code : `other: ${String(error)}`;
  }
  return 'opened';
}

describe('the shared signing fixture', () => {
  interface Sign {
    public_key: string;
    signed: { label: string; statement_hex: string; signature_hex: string }[];
    refused: { name: string; label: string; statement_hex: string; signature_hex: string }[];
  }
  const f = fixture<Sign>('sign.json');
  const publicKey = hex(f.public_key);

  it('has the sizes the plan fixes', () => {
    expect(publicKey).toHaveLength(PUBLIC_KEY_SIZE);
    expect(publicKey[0]).toBe(ALG_ED25519_MLDSA65);
    for (const s of f.signed) expect(hex(s.signature_hex)).toHaveLength(SIGNATURE_SIZE);
  });

  it('verifies every signature', () => {
    for (const s of f.signed) expect(verifyHybrid(publicKey, Buffer.from(s.label), hex(s.statement_hex), hex(s.signature_hex)), s.label).toBe(true);
  });

  it('refuses every refused case', () => {
    expect(f.refused.map((r) => r.name)).toEqual(expect.arrayContaining(['ML-DSA half signed with another context', 'ML-DSA half signed with an empty context', 'Ed25519 half and ML-DSA half signed different statements']));
    expect(f.refused.length).toBeGreaterThanOrEqual(12);
    for (const r of f.refused) {
      expect(verifyHybrid(publicKey, Buffer.from(r.label), hex(r.statement_hex), hex(r.signature_hex)), r.name).toBe(false);
    }
  });
});

describe('the hybrid signature', () => {
  const keys = hybridKeys();
  const sig = signHybrid(keys, statement);

  it('passes when both halves are good', () => {
    expect(sig).toHaveLength(SIGNATURE_SIZE);
    expect(verifyHybrid(keys.publicKey, label, statement, sig)).toBe(true);
  });

  it('refuses a changed statement or label', () => {
    expect(verifyHybrid(keys.publicKey, label, Buffer.from('a1', 'hex'), sig)).toBe(false);
    expect(verifyHybrid(keys.publicKey, Buffer.from('cdv/v1/sig-completion'), statement, sig)).toBe(false);
  });

  it('refuses a bad Ed25519 half and a bad ML-DSA half', () => {
    expect(verifyHybrid(keys.publicKey, label, statement, flip(sig, 1))).toBe(false);
    expect(verifyHybrid(keys.publicKey, label, statement, flip(sig, 65))).toBe(false);
    expect(verifyHybrid(keys.publicKey, label, statement, flip(sig, SIGNATURE_SIZE - 1))).toBe(false);
  });

  it('refuses an ML-DSA half from another signer', () => {
    const other = signHybrid(hybridKeys(), statement);
    const mixed = Buffer.concat([sig.subarray(0, 65), other.subarray(65)]);
    expect(verifyHybrid(keys.publicKey, label, statement, mixed)).toBe(false);
  });

  it('refuses an Ed25519 half from another signer', () => {
    const other = signHybrid(hybridKeys(), statement);
    const mixed = Buffer.concat([other.subarray(0, 65), sig.subarray(65)]);
    expect(verifyHybrid(keys.publicKey, label, statement, mixed)).toBe(false);
  });

  it('refuses a missing ML-DSA half, with or without padding, and an Ed25519-only signature', () => {
    expect(verifyHybrid(keys.publicKey, label, statement, sig.subarray(0, 65))).toBe(false);
    expect(verifyHybrid(keys.publicKey, label, statement, Buffer.concat([sig.subarray(0, 65), Buffer.alloc(SIGNATURE_SIZE - 65)]))).toBe(false);
    expect(verifyHybrid(keys.publicKey, label, statement, sig.subarray(1, 65))).toBe(false);
    expect(verifyHybrid(keys.publicKey, label, statement, Buffer.alloc(0))).toBe(false);
  });

  it('refuses another algorithm id, in the signature, in the signed bytes and in the key', () => {
    expect(verifyHybrid(keys.publicKey, label, statement, Buffer.concat([Buffer.from([2]), sig.subarray(1)]))).toBe(false);
    expect(verifyHybrid(keys.publicKey, label, statement, Buffer.concat([Buffer.from([0]), sig.subarray(1)]))).toBe(false);
    const signedAsTwo = signHybrid(keys, statement, 2);
    expect(verifyHybrid(keys.publicKey, label, statement, signedAsTwo)).toBe(false);
    expect(verifyHybrid(keys.publicKey, label, statement, Buffer.concat([Buffer.from([1]), signedAsTwo.subarray(1)]))).toBe(false);
  });

  it('refuses an ML-DSA half signed with another context or an empty one', () => {
    for (const context of [Buffer.from('cdv/v1/other'), Buffer.alloc(0), Buffer.from('cdv/v1/hybrid-sig\0')]) {
      expect(verifyHybrid(keys.publicKey, label, statement, signHybrid(keys, statement, 1, context))).toBe(false);
    }
  });

  it('throws a key fault for a key that is not a valid hybrid key', () => {
    const kindOf = (key: Buffer): string => {
      try {
        verifyHybrid(key, label, statement, sig);
      } catch (error) {
        return error instanceof SignKeyError ? error.kind : `other: ${String(error)}`;
      }
      return 'none';
    };
    expect(kindOf(Buffer.concat([Buffer.from([2]), keys.publicKey.subarray(1)]))).toBe('algorithm');
    expect(kindOf(Buffer.alloc(PUBLIC_KEY_SIZE))).toBe('algorithm');
    expect(kindOf(keys.publicKey.subarray(1, 33))).toBe('algorithm');
    expect(kindOf(Buffer.concat([Buffer.from([1]), keys.publicKey.subarray(2, 34)]))).toBe('key');
    expect(kindOf(keys.publicKey.subarray(0, 1984))).toBe('key');
    expect(kindOf(Buffer.concat([keys.publicKey, Buffer.from([0])]))).toBe('key');
    expect(kindOf(Buffer.alloc(0))).toBe('key');
  });
});

describe('an envelope with a bad signature', () => {
  const resigned = (sig: (b: ReturnType<typeof build>) => Buffer) => {
    const b = build();
    return { envelope: { ...b.envelope, sig: sig(b).toString('base64url') }, want: b.want };
  };

  it('opens with the hybrid signature', () => {
    const { envelope, want } = build();
    expect(codeOf(() => openEnvelope(envelope, want))).toBe('opened');
  });

  it('is refused when the ML-DSA half is missing, wrong or from another signer', () => {
    for (const make of [
      (b: ReturnType<typeof build>) => signHybrid(b.signKeys, b.statement).subarray(0, 65),
      (b: ReturnType<typeof build>) => flip(signHybrid(b.signKeys, b.statement), 100),
      (b: ReturnType<typeof build>) => Buffer.concat([signHybrid(b.signKeys, b.statement).subarray(0, 65), signHybrid(hybridKeys(), b.statement).subarray(65)]),
    ]) {
      const { envelope, want } = resigned(make);
      expect(codeOf(() => openEnvelope(envelope, want))).toBe('signature');
    }
  });

  it('is refused when it is an Ed25519 signature only', () => {
    const edOnly = resigned((b) => edSignature(b));
    expect(codeOf(() => openEnvelope(edOnly.envelope, edOnly.want))).toBe('signature');
    const padded = resigned((b) => Buffer.concat([Buffer.from([1]), edSignature(b), Buffer.alloc(3309)]));
    expect(codeOf(() => openEnvelope(padded.envelope, padded.want))).toBe('signature');
  });

  it('is refused for another algorithm id', () => {
    const { envelope, want } = resigned((b) => signHybrid(b.signKeys, b.statement, 2));
    expect(codeOf(() => openEnvelope(envelope, want))).toBe('signature');
  });

  it('is refused when the customer key is another hybrid key', () => {
    const b = build();
    expect(codeOf(() => openEnvelope(b.envelope, { ...b.want, signKey: hybridKeys().publicKey }))).toBe('signature');
  });

  it('is refused for a wrong or empty ML-DSA context', () => {
    for (const context of [Buffer.from('cdv/v1/other'), Buffer.alloc(0)]) {
      const { envelope, want } = resigned((b) => signHybrid(b.signKeys, b.statement, 1, context));
      expect(codeOf(() => openEnvelope(envelope, want))).toBe('signature');
    }
  });
});

describe('the ML-DSA context guard', () => {
  it('refuses to verify on a Node that ignores the context', async () => {
    const real = crypto.verify;
    vi.resetModules();
    const spy = vi.spyOn(crypto, 'verify').mockImplementation(((algorithm: null, data: Buffer, key: crypto.VerifyKeyObjectInput, signature: Buffer) =>
      real(algorithm, data, 'context' in key ? { ...key, context: undefined } : key, signature)) as unknown as typeof crypto.verify);
    try {
      const fresh = await import('../src/hybridsig.js');
      const keys = hybridKeys();
      expect(() => fresh.verifyHybrid(keys.publicKey, label, statement, signHybrid(keys, statement))).toThrow(/ignores the ML-DSA context/);
    } finally {
      spy.mockRestore();
    }
  });
});

describe('an envelope checked against a pinned key that is not valid', () => {
  const messageOf = (run: () => unknown): string => {
    try {
      run();
    } catch (error) {
      return error instanceof EnvelopeError ? `${error.code}: ${error.message}` : `other: ${String(error)}`;
    }
    return 'opened';
  };

  it('gives a key fault, not a signature fault', () => {
    const b = build();
    const open = (signKey: Buffer): string => messageOf(() => openEnvelope(b.envelope, { ...b.want, signKey }));
    const bad = 'key: the signing key is not valid: expected a 1,985-byte Ed25519 + ML-DSA-65 key';
    const other = 'key: the signing key uses an unsupported algorithm: only Ed25519 + ML-DSA-65 is supported';
    expect(open(b.signKeys.publicKey.subarray(1, 33))).toBe(other);
    expect(open(Buffer.concat([Buffer.from([2]), b.signKeys.publicKey.subarray(1)]))).toBe(other);
    expect(open(Buffer.alloc(PUBLIC_KEY_SIZE))).toBe(other);
    expect(open(b.signKeys.publicKey.subarray(0, 1984))).toBe(bad);
    expect(open(Buffer.alloc(0))).toBe(bad);
  });

  it('keeps a signature fault for a fault in sig, even with a good key', () => {
    const b = build();
    const sig = Buffer.from(String(b.envelope['sig']), 'base64url');
    for (const changed of [flip(sig, 1), sig.subarray(0, 65), Buffer.concat([Buffer.from([2]), sig.subarray(1)])]) {
      expect(messageOf(() => openEnvelope({ ...b.envelope, sig: changed.toString('base64url') }, b.want))).toBe('signature: the signature does not check');
    }
  });
});

describe('a Node without working ML-DSA', () => {
  it('gives the same clear error for a good and a bad signature, and never calls a good key invalid', async () => {
    const keys = hybridKeys();
    const good = signHybrid(keys, statement);
    vi.resetModules();
    const spy = vi.spyOn(crypto, 'generateKeyPairSync').mockImplementation(() => {
      throw new Error('no ml-dsa here');
    });
    try {
      const fresh = await import('../src/hybridsig.js');
      for (const sig of [good, flip(good, 100), Buffer.alloc(3)]) {
        expect(() => fresh.verifyHybrid(keys.publicKey, label, statement, sig)).toThrow('use Node 24.15 or later');
      }
      expect(() => fresh.parseSignKey(keys.publicKey)).toThrow('use Node 24.15 or later');
      expect(() => fresh.parseSignKey(keys.publicKey.subarray(1, 33))).toThrow(fresh.SignKeyError);
    } finally {
      spy.mockRestore();
    }
  });

  it('refuses to start when the context is ignored', async () => {
    const { publicKey } = hybridKeys();
    vi.resetModules();
    const spy = vi.spyOn(crypto, 'verify').mockImplementation((() => true) as never);
    try {
      const fresh = await import('../src/hybridsig.js');
      expect(() => fresh.parseSignKey(publicKey)).toThrow('ignores the ML-DSA context');
    } finally {
      spy.mockRestore();
    }
  });
});

describe('a key with an unusable Ed25519 half', () => {
  it('is refused as a key fault', () => {
    const keys = hybridKeys();
    const spy = vi.spyOn(crypto, 'createPublicKey');
    spy.mockImplementationOnce(() => {
      throw new Error('bad point');
    });
    try {
      expect(() => verifyHybrid(keys.publicKey, label, statement, signHybrid(keys, statement))).toThrow(SignKeyError);
    } finally {
      spy.mockRestore();
    }
  });
});

