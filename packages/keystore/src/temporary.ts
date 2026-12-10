import { randomBytes } from '@noble/hashes/utils';

import { publicRaw } from './software';
import type { Keystore, SignatureAlgorithm } from './types';

function alias(): string {
  const bytes = randomBytes(8);
  let hex = '';
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, '0');
  }
  return `ity-tmp-${hex}`;
}

/**
 * Create one hardware key, sign once, and delete the key.
 * The key requires a biometric on that use. The default algorithm is ES256.
 */
export async function signWithTemporaryKey(
  store: Keystore,
  message: Uint8Array,
  options?: { algorithm?: SignatureAlgorithm; promptTitle?: string },
): Promise<{
  signature: Uint8Array;
  publicRaw: Uint8Array;
  algorithm: SignatureAlgorithm;
}> {
  const algorithm = options?.algorithm === 'ES384' ? 'ES384' : 'ES256';
  const name = alias();
  const record = await store.generateKey({
    alias: name,
    purpose: 'temporary',
    algorithm,
    requireBiometric: true,
    preferStrongBox: true,
  });
  try {
    const signature = await store.sign(
      name,
      message,
      options?.promptTitle ?? 'Approve this signature',
    );
    return {
      signature,
      publicRaw: publicRaw(record),
      algorithm: record.algorithm,
    };
  } finally {
    await store.deleteKey(name);
  }
}
