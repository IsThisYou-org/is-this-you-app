import { verifySignedZone } from '@isthisyou/dnssec-zone';
import { SoftwareKeystore } from '@isthisyou/keystore';

import { AppController } from '../src/app/controller';
import { killSwitchCopy } from '../src/killswitch';

function memory() {
  const data = new Map<string, string>();
  return {
    async getItem(key: string) {
      return data.get(key) ?? null;
    },
    async setItem(key: string, value: string) {
      data.set(key, value);
    },
  };
}

test('two domains keep separate keys, and a stale serial is re-signed without a biometric', async () => {
  const store = new SoftwareKeystore();
  let now = 1_800_000_000;
  const posts: unknown[] = [];
  let failOnce = true;
  const fetchImpl = async (_url: string, init?: { body?: string }) => {
    const body = JSON.parse(init?.body ?? '{}') as {
      rrsets: { type: string; rrdatas: string[] }[];
    };
    posts.push(body);
    const soa = body.rrsets.find(rr => rr.type === 'SOA')?.rrdatas[0] ?? '';
    const serial = Number(soa.split(/\s+/)[2]);
    if (failOnce) {
      failOnce = false;
      return {
        ok: false,
        status: 422,
        async json() {
          return {
            error: 'serial_stale',
            message: 'SOA serial is outside the freshness window',
          };
        },
        async text() {
          return '';
        },
      };
    }
    return {
      ok: true,
      status: 200,
      async json() {
        return { serial, catalogUpdated: true };
      },
      async text() {
        return '';
      },
    };
  };
  const app = new AppController(store, memory(), fetchImpl as never, () => now);
  await app.addDomain('one.example');
  await app.addDomain('two.example');
  await app.generateKeys('one.example');
  await app.generateKeys('two.example');
  expect(app.getDomain('one.example').ksk?.alias).not.toBe(
    app.getDomain('two.example').ksk?.alias,
  );
  const prompts = store.biometricPromptCount();
  await app.signAndUpload('one.example');
  expect(store.biometricPromptCount()).toBe(prompts);
  expect(app.getDomain('one.example').ksk?.algorithm).toBe('ES256');
  expect(app.getDomain('one.example').ksk?.requireBiometric).toBe(false);
  expect(app.getDomain('one.example').zsk?.requireBiometric).toBe(false);
  expect(posts.length).toBe(2);
  expect(app.getDomain('one.example').lastUpload?.serial).toBeGreaterThan(0);
  expect(app.getDomain('two.example').lastUpload).toBeNull();

  now += 8 * 24 * 60 * 60;
  const due = await app.resignDueDomains();
  expect(due).toEqual(['one.example']);
  expect(store.biometricPromptCount()).toBe(prompts);
});

test('a domain can generate ES384 zone keys and publish algorithm 14', async () => {
  const store = new SoftwareKeystore();
  const now = 1_800_000_000;
  const fetchImpl = async (_url: string, init?: { body?: string }) => {
    const body = JSON.parse(init?.body ?? '{}') as {
      rrsets: { type: string; rrdatas: string[] }[];
    };
    const soa = body.rrsets.find(rr => rr.type === 'SOA')?.rrdatas[0] ?? '';
    return {
      ok: true,
      status: 200,
      async json() {
        return { serial: Number(soa.split(/\s+/)[2]), catalogUpdated: true };
      },
      async text() {
        return '';
      },
    };
  };
  const app = new AppController(store, memory(), fetchImpl as never, () => now);
  await app.addDomain('wide.example', { keyAlgorithm: 'ES384' });
  await app.generateKeys('wide.example');
  expect(app.getDomain('wide.example').ksk?.algorithm).toBe('ES384');
  expect(app.getDomain('wide.example').zsk?.algorithm).toBe('ES384');
  expect(app.dsPresentation('wide.example')).toMatch(/ IN DS \d+ 14 2 /);
  const prompts = store.biometricPromptCount();
  await app.signAndUpload('wide.example');
  expect(store.biometricPromptCount()).toBe(prompts);
  verifySignedZone(app.getDomain('wide.example').lastZone!, now);
});

test('a domain pool uses keyAlgorithm and signs only a published key', async () => {
  const store = new SoftwareKeystore();
  const app = new AppController(
    store,
    memory(),
    undefined,
    () => 1_800_000_000,
  );
  await app.addDomain('wide.example', { keyAlgorithm: 'ES384' });
  const before = store.biometricPromptCount();
  const [created] = await app.createTemporaryKeys('wide.example');
  expect(store.biometricPromptCount()).toBe(before);
  expect(created.algorithm).toBe('ES384');
  expect(created.publicRaw.length).toBe(96);
  expect(created.published).toBe(false);
  await expect(
    app.signTemporaryKey('wide.example', created.alias, Uint8Array.from([1])),
  ).rejects.toThrow(/POOL_KEY_NOT_PUBLISHED/);
  await app.markTemporaryKeysPublished('wide.example', [created.alias]);
  const signed = await app.signTemporaryKey(
    'wide.example',
    created.alias,
    Uint8Array.from([1, 2, 3]),
  );
  expect(store.biometricPromptCount()).toBe(before + 1);
  expect(signed.signature.length).toBe(96);
  expect(await store.getKey(created.alias)).toBeNull();
  const left = await app.listTemporaryKeys('wide.example');
  expect(left).toHaveLength(1);
  expect(left[0].published).toBe(false);
  expect(left[0].algorithm).toBe('ES384');
  await app.deleteTemporaryKey('wide.example', left[0].alias);
  expect(await app.listTemporaryKeys('wide.example')).toEqual([]);
  expect(store.biometricPromptCount()).toBe(before + 1);
  expect(await store.getKey(left[0].alias)).toBeNull();
});

test('kill switch copy explains DS withdrawal and that it is not instant', () => {
  const copy = killSwitchCopy('one.example', 'one.example. IN DS 1 13 2 ab');
  const text = [...copy.steps, ...copy.warnings, copy.effect].join(' ');
  expect(text).toMatch(/not instant|minutes/i);
  expect(text).toMatch(/empty zone is not a substitute/i);
  expect(text).toMatch(/DS/);
});
