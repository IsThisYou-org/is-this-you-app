import { sha256 } from '@noble/hashes/sha2';
import { randomBytes } from '@noble/hashes/utils';

import { publicRaw } from './software';
import type { KeyRecord, Keystore, SignatureAlgorithm } from './types';

export interface PoolKey {
  alias: string;
  algorithm: SignatureAlgorithm;
  /** Raw X || Y. 64 bytes for ES256, 96 bytes for ES384. */
  publicRaw: Uint8Array;
  /**
   * True after a publisher has accepted this public key for DNS.
   * A key cannot sign until this is true.
   */
  published: boolean;
}

/** Public key material a DNS publisher needs. This package does not publish DNS. */
export interface TemporaryKeyPublication {
  alias: string;
  algorithm: SignatureAlgorithm;
  publicRaw: Uint8Array;
}

/**
 * Publishes temporary-key public keys in DNS before they are used.
 * The keystore has no DNS client; a caller supplies one of these.
 */
export interface TemporaryKeyPublisher {
  publish(keys: TemporaryKeyPublication[]): Promise<void>;
}

export interface TemporaryKeyPoolOptions {
  /** Owner of this pool, such as a domain apex. Pools do not share keys. */
  scope?: string;
  /** Domain `keyAlgorithm`. Defaults to ES256. */
  algorithm?: SignatureAlgorithm;
  /** Aliases whose public keys are already published. */
  published?: Iterable<string>;
  onPublishedChange?: (aliases: string[]) => void;
}

/**
 * Temporary keys are created ahead of use and deleted after a single signature.
 * Creation and deletion do not prompt. Signing does.
 */
export class TemporaryKeyPool {
  private readonly prefix: string;
  private readonly algorithm: SignatureAlgorithm;
  private readonly published = new Set<string>();
  private readonly onPublishedChange?: (aliases: string[]) => void;

  constructor(
    private readonly store: Keystore,
    options: TemporaryKeyPoolOptions = {},
  ) {
    const scope = options.scope ?? 'app';
    this.prefix = `ity-tmp-${scopeHex(scope)}-`;
    this.algorithm = options.algorithm === 'ES384' ? 'ES384' : 'ES256';
    for (const alias of options.published ?? []) {
      this.published.add(alias);
    }
    this.onPublishedChange = options.onPublishedChange;
  }

  publishedAliases(): string[] {
    return [...this.published];
  }

  /** Create hardware keys in the background. No biometric prompt. */
  async create(count = 1): Promise<PoolKey[]> {
    if (!Number.isInteger(count) || count < 1) {
      throw new Error('Pool key count must be a positive integer');
    }
    const created: PoolKey[] = [];
    for (let i = 0; i < count; i++) {
      created.push(await this.createOne(this.algorithm));
    }
    return created;
  }

  /** Every pool key that still exists, with its public key and algorithm. */
  async list(): Promise<PoolKey[]> {
    await this.prunePublished();
    const keys = await this.store.listKeys();
    return keys
      .filter(
        key => key.purpose === 'temporary' && key.alias.startsWith(this.prefix),
      )
      .map(key => this.toPoolKey(key))
      .sort((a, b) => (a.alias < b.alias ? -1 : a.alias > b.alias ? 1 : 0));
  }

  /**
   * Record that these public keys are now published.
   * Does not publish anything itself.
   */
  async markPublished(aliases: string[]): Promise<void> {
    const known = new Set((await this.list()).map(key => key.alias));
    for (const alias of aliases) {
      if (!known.has(alias)) {
        throw new Error(`POOL_KEY_NOT_FOUND ${alias}`);
      }
      this.published.add(alias);
    }
    this.emitPublished();
  }

  /**
   * Sign with one existing published pool key, then delete it and create a replacement.
   * The replacement is not published. Creating the replacement does not prompt.
   */
  async sign(
    alias: string,
    message: Uint8Array,
    promptTitle = 'Approve this signature',
  ): Promise<{
    signature: Uint8Array;
    publicRaw: Uint8Array;
    algorithm: SignatureAlgorithm;
  }> {
    const key = (await this.list()).find(item => item.alias === alias);
    if (!key) {
      throw new Error(`POOL_KEY_NOT_FOUND ${alias}`);
    }
    if (!key.published) {
      throw new Error(`POOL_KEY_NOT_PUBLISHED ${alias}`);
    }
    const signature = await this.store.sign(alias, message, promptTitle);
    await this.store.deleteKey(alias);
    this.published.delete(alias);
    this.emitPublished();
    await this.createOne(key.algorithm);
    return {
      signature,
      publicRaw: key.publicRaw,
      algorithm: key.algorithm,
    };
  }

  /** Delete one pool key. No biometric prompt, and no replacement is created. */
  async delete(alias: string): Promise<void> {
    const key = (await this.list()).find(item => item.alias === alias);
    if (!key) {
      throw new Error(`POOL_KEY_NOT_FOUND ${alias}`);
    }
    await this.store.deleteKey(alias);
    this.published.delete(alias);
    this.emitPublished();
  }

  private async createOne(algorithm: SignatureAlgorithm): Promise<PoolKey> {
    const alias = `${this.prefix}${hex(randomBytes(8))}`;
    const record = await this.store.generateKey({
      alias,
      purpose: 'temporary',
      algorithm,
      requireBiometric: true,
      preferStrongBox: true,
    });
    return this.toPoolKey(record);
  }

  private async prunePublished(): Promise<void> {
    const keys = await this.store.listKeys();
    const known = new Set(
      keys
        .filter(
          key =>
            key.purpose === 'temporary' && key.alias.startsWith(this.prefix),
        )
        .map(key => key.alias),
    );
    let changed = false;
    for (const alias of this.published) {
      if (!known.has(alias)) {
        this.published.delete(alias);
        changed = true;
      }
    }
    if (changed) {
      this.emitPublished();
    }
  }

  private toPoolKey(record: KeyRecord): PoolKey {
    return {
      alias: record.alias,
      algorithm: record.algorithm,
      publicRaw: publicRaw(record),
      published: this.published.has(record.alias),
    };
  }

  private emitPublished(): void {
    this.onPublishedChange?.([...this.published]);
  }
}

/**
 * Ask `publisher` to publish every unpublished pool key, then mark those keys published.
 * If `publish` throws, nothing is marked published.
 */
export async function publishPoolKeys(
  pool: TemporaryKeyPool,
  publisher: TemporaryKeyPublisher,
): Promise<PoolKey[]> {
  const pending = (await pool.list()).filter(key => !key.published);
  if (pending.length === 0) {
    return pool.list();
  }
  await publisher.publish(
    pending.map(key => ({
      alias: key.alias,
      algorithm: key.algorithm,
      publicRaw: key.publicRaw,
    })),
  );
  await pool.markPublished(pending.map(key => key.alias));
  return pool.list();
}

function scopeHex(scope: string): string {
  const bytes = Uint8Array.from(scope, char => char.charCodeAt(0));
  return hex(sha256(bytes).subarray(0, 6));
}

function hex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) {
    out += b.toString(16).padStart(2, '0');
  }
  return out;
}
