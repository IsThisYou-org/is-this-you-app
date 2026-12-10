export type HardwareTier = 'strongbox' | 'tee' | 'software';

/** ES256 is P-256. ES384 is P-384. Key generation defaults to ES256. */
export type SignatureAlgorithm = 'ES256' | 'ES384';

/**
 * ksk and zsk are zone keys and are not biometric.
 * temporary is one hardware key in a pool. It is created and deleted with no
 * prompt, and every sign requires a biometric.
 * site, agent, log, and recovery are accepted and unused by the screens.
 */
export type KeyPurpose =
  | 'ksk'
  | 'zsk'
  | 'temporary'
  | 'site'
  | 'agent'
  | 'log'
  | 'recovery';

export interface KeyRecord {
  alias: string;
  purpose: KeyPurpose;
  algorithm: SignatureAlgorithm;
  hardwareTier: HardwareTier;
  requireBiometric: boolean;
  spkiDerBase64: string;
  publicRawBase64: string;
  createdAt: number;
  simulator: boolean;
}

export interface Attestation {
  alias: string;
  purpose: KeyPurpose;
  challengeBase64: string;
  spkiDerBase64: string;
  hardwareTier: HardwareTier;
  simulator: boolean;
  certChainDerBase64: string[];
  attestationError?: string;
  statementJson?: string;
}

export interface GenerateKeyRequest {
  alias: string;
  purpose: KeyPurpose;
  /** Defaults to ES256. */
  algorithm?: SignatureAlgorithm;
  requireBiometric: boolean;
  attestationChallenge?: Uint8Array;
  preferStrongBox?: boolean;
}

export function resolvedAlgorithm(
  request: GenerateKeyRequest,
): SignatureAlgorithm {
  if (request.algorithm == null || request.algorithm === 'ES256') {
    return 'ES256';
  }
  if (request.algorithm === 'ES384') {
    return 'ES384';
  }
  throw new Error('Unsupported signature algorithm');
}

/** Zone keys are not biometric. A temporary key requires a biometric on every use. */
export function assertKeyRequest(
  request: GenerateKeyRequest,
): SignatureAlgorithm {
  const algorithm = resolvedAlgorithm(request);
  if (
    (request.purpose === 'ksk' || request.purpose === 'zsk') &&
    request.requireBiometric
  ) {
    throw new Error('Zone keys are not biometric');
  }
  if (request.purpose === 'temporary' && !request.requireBiometric) {
    throw new Error('A temporary key requires a biometric on every use');
  }
  return algorithm;
}

export interface HardwareInfo {
  strongBoxAvailable: boolean;
}

export interface Keystore {
  readonly kind: 'android' | 'software';
  generateKey(request: GenerateKeyRequest): Promise<KeyRecord>;
  getKey(alias: string): Promise<KeyRecord | null>;
  listKeys(): Promise<KeyRecord[]>;
  deleteKey(alias: string): Promise<void>;
  sign(
    alias: string,
    message: Uint8Array,
    promptTitle?: string,
  ): Promise<Uint8Array>;
  signMany(alias: string, messages: Uint8Array[]): Promise<Uint8Array[]>;
  attest(alias: string, challenge: Uint8Array): Promise<Attestation>;
  hardwareInfo(): Promise<HardwareInfo>;
  biometricPromptCount(): number;
}
