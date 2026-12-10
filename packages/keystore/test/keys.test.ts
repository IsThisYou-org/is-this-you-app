import {
  SoftwareKeystore,
  TemporaryKeyPool,
  publicRaw,
  publishPoolKeys,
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

test('pool keys are created without a biometric and sign only after publication', async () => {
  const store = new SoftwareKeystore();
  const message = Uint8Array.from([4, 5, 6]);
  await expect(
    new TemporaryKeyPool(store).sign('missing', message),
  ).rejects.toThrow(/POOL_KEY_NOT_FOUND/);
  expect(await store.listKeys()).toEqual([]);
  expect(store.biometricPromptCount()).toBe(0);

  for (const algorithm of ['ES256', 'ES384'] as const) {
    const pool = new TemporaryKeyPool(store, { scope: algorithm, algorithm });
    const before = store.biometricPromptCount();
    const [created] = await pool.create(1);
    expect(store.biometricPromptCount()).toBe(before);
    expect(created.algorithm).toBe(algorithm);
    expect(created.publicRaw.length).toBe(algorithm === 'ES384' ? 96 : 64);
    expect(created.published).toBe(false);
    expect((await pool.list()).map(key => key.alias)).toEqual([created.alias]);

    await expect(pool.sign(created.alias, message)).rejects.toThrow(
      /POOL_KEY_NOT_PUBLISHED/,
    );
    expect(store.biometricPromptCount()).toBe(before);
    expect(await store.getKey(created.alias)).not.toBeNull();

    const published: string[] = [];
    const listed = await publishPoolKeys(pool, {
      async publish(keys) {
        expect(keys).toEqual([
          {
            alias: created.alias,
            algorithm,
            publicRaw: created.publicRaw,
          },
        ]);
        published.push(...keys.map(key => key.alias));
      },
    });
    expect(published).toEqual([created.alias]);
    expect(listed.find(key => key.alias === created.alias)?.published).toBe(
      true,
    );

    const signed = await pool.sign(created.alias, message);
    expect(store.biometricPromptCount()).toBe(before + 1);
    expect(signed.algorithm).toBe(algorithm);
    expect(signed.signature.length).toBe(algorithm === 'ES384' ? 96 : 64);
    expect(signed.publicRaw).toEqual(created.publicRaw);
    expect(await store.getKey(created.alias)).toBeNull();
    await expect(pool.sign(created.alias, message)).rejects.toThrow(
      /POOL_KEY_NOT_FOUND/,
    );
    expect(store.biometricPromptCount()).toBe(before + 1);

    const remaining = await pool.list();
    expect(remaining).toHaveLength(1);
    expect(remaining[0].alias).not.toBe(created.alias);
    expect(remaining[0].algorithm).toBe(algorithm);
    expect(remaining[0].published).toBe(false);
    expect(remaining[0].publicRaw.length).toBe(created.publicRaw.length);
  }
});

test('deleting a pool key does not prompt and the key cannot be used', async () => {
  const store = new SoftwareKeystore();
  const pool = new TemporaryKeyPool(store, {
    scope: 'discard',
    algorithm: 'ES256',
  });
  const [created] = await pool.create(1);
  await pool.markPublished([created.alias]);
  const before = store.biometricPromptCount();
  await pool.delete(created.alias);
  expect(store.biometricPromptCount()).toBe(before);
  expect(await store.getKey(created.alias)).toBeNull();
  expect(await pool.list()).toEqual([]);
  await expect(pool.sign(created.alias, Uint8Array.from([1]))).rejects.toThrow(
    /POOL_KEY_NOT_FOUND/,
  );
  expect(store.biometricPromptCount()).toBe(before);
});

test('a publisher failure leaves the pool key unpublished', async () => {
  const store = new SoftwareKeystore();
  const pool = new TemporaryKeyPool(store, { algorithm: 'ES384' });
  const [created] = await pool.create(1);
  await expect(
    publishPoolKeys(pool, {
      async publish() {
        throw new Error('dns unavailable');
      },
    }),
  ).rejects.toThrow(/dns unavailable/);
  expect((await pool.list())[0].published).toBe(false);
  await expect(pool.sign(created.alias, Uint8Array.from([1]))).rejects.toThrow(
    /POOL_KEY_NOT_PUBLISHED/,
  );
  expect(store.biometricPromptCount()).toBe(0);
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
