import {
  SoftwareKeystore,
  publicRaw,
  signWithTemporaryKey,
} from '../src/index';

test('key generation defaults to ES256 and can create ES384', async () => {
  const store = new SoftwareKeystore();
  const p256 = await store.generateKey({
    alias: 'a',
    purpose: 'ksk',
    requireBiometric: false,
  });
  const p384 = await store.generateKey({
    alias: 'b',
    purpose: 'zsk',
    algorithm: 'ES384',
    requireBiometric: false,
  });
  expect(p256.algorithm).toBe('ES256');
  expect(publicRaw(p256).length).toBe(64);
  expect(p384.algorithm).toBe('ES384');
  expect(publicRaw(p384).length).toBe(96);

  const message = Uint8Array.from([9, 8, 7]);
  expect((await store.sign('a', message)).length).toBe(64);
  expect((await store.sign('b', message)).length).toBe(96);
  expect(store.biometricPromptCount()).toBe(0);
});

test('zone keys reject a biometric requirement', async () => {
  const store = new SoftwareKeystore();
  await expect(
    store.generateKey({ alias: 'ksk', purpose: 'ksk', requireBiometric: true }),
  ).rejects.toThrow(/not biometric/);
  await expect(
    store.generateKey({
      alias: 'zsk',
      purpose: 'zsk',
      algorithm: 'ES384',
      requireBiometric: true,
    }),
  ).rejects.toThrow(/not biometric/);
});

test('a temporary key is biometric on every use and is deleted after signing', async () => {
  const store = new SoftwareKeystore();
  const kept = await store.generateKey({
    alias: 'kept',
    purpose: 'temporary',
    requireBiometric: true,
  });
  expect(kept.algorithm).toBe('ES256');
  const before = store.biometricPromptCount();
  await store.sign('kept', Uint8Array.from([1]));
  await store.sign('kept', Uint8Array.from([2]));
  expect(store.biometricPromptCount()).toBe(before + 2);
  await expect(store.signMany('kept', [Uint8Array.from([1])])).rejects.toThrow(
    /BIOMETRIC_BATCH_REFUSED/,
  );

  const message = Uint8Array.from([4, 5, 6]);
  const first = await signWithTemporaryKey(store, message);
  const second = await signWithTemporaryKey(store, message, {
    algorithm: 'ES384',
  });
  expect(store.biometricPromptCount()).toBe(before + 4);
  expect(first.algorithm).toBe('ES256');
  expect(first.signature.length).toBe(64);
  expect(first.publicRaw.length).toBe(64);
  expect(second.algorithm).toBe('ES384');
  expect(second.signature.length).toBe(96);
  expect(second.publicRaw.length).toBe(96);
  expect(first.publicRaw).not.toEqual(second.publicRaw);
  expect((await store.listKeys()).map(key => key.alias)).toEqual(['kept']);
});

test('an unknown algorithm is rejected', async () => {
  const store = new SoftwareKeystore();
  await expect(
    store.generateKey({
      alias: 'nope',
      purpose: 'ksk',
      algorithm: 'ES512' as 'ES256',
      requireBiometric: false,
    }),
  ).rejects.toThrow(/Unsupported signature algorithm/);
});
