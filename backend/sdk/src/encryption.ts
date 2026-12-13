import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import type {
  EncryptedFieldEnvelope,
  PostQuantumEncryptedFieldAlgorithm,
} from './types.js';

export interface PlatformManagedEncryptedFieldOptions {
  keyId: string;
  masterSecret: string;
}

export interface ByokEncryptedFieldOptions {
  keyId: string;
  plaintextDataKey: string | Uint8Array;
  encryptedDataKey: string;
  kmsEncryptionContext?: Record<string, string>;
}

export interface PostQuantumEncryptedFieldOptions {
  alg?: PostQuantumEncryptedFieldAlgorithm;
  keyId: string;
  publicKey: string | Uint8Array;
  aad?: string;
}

export interface HybridPostQuantumEncryptedFieldOptions {
  keyId: string;
  publicKey: string | Uint8Array;
  aad?: string;
}

export interface GeneratedPostQuantumEncryptionKeyPair {
  alg: PostQuantumEncryptedFieldAlgorithm;
  publicKey: string;
  secretKey: string;
  publicKeyBytes: Uint8Array;
  secretKeyBytes: Uint8Array;
}

type EncryptedFieldOptions =
  | PlatformManagedEncryptedFieldOptions
  | ByokEncryptedFieldOptions;

export function createPlatformManagedEncryptedField(
  value: string,
  options: PlatformManagedEncryptedFieldOptions,
): Promise<EncryptedFieldEnvelope> {
  return createEncryptedField(value, options);
}

export function createPlatformManagedEncryptedJsonField(
  value: unknown,
  options: PlatformManagedEncryptedFieldOptions,
): Promise<EncryptedFieldEnvelope> {
  return createEncryptedField(JSON.stringify(value), options);
}

export function createByokEncryptedField(
  value: string,
  options: ByokEncryptedFieldOptions,
): Promise<EncryptedFieldEnvelope> {
  return createEncryptedField(value, options);
}

export function createByokEncryptedJsonField(
  value: unknown,
  options: ByokEncryptedFieldOptions,
): Promise<EncryptedFieldEnvelope> {
  return createEncryptedField(JSON.stringify(value), options);
}

export function createHybridPostQuantumEncryptedField(
  value: string,
  options: HybridPostQuantumEncryptedFieldOptions,
): Promise<EncryptedFieldEnvelope> {
  return createPostQuantumEncryptedField(value, {
    ...options,
    alg: 'X25519-ML-KEM-768-AES-256-GCM',
  });
}

export function createHybridPostQuantumEncryptedJsonField(
  value: unknown,
  options: HybridPostQuantumEncryptedFieldOptions,
): Promise<EncryptedFieldEnvelope> {
  return createPostQuantumEncryptedField(JSON.stringify(value), {
    ...options,
    alg: 'X25519-ML-KEM-768-AES-256-GCM',
  });
}

export async function createPostQuantumEncryptedField(
  value: string,
  options: PostQuantumEncryptedFieldOptions,
): Promise<EncryptedFieldEnvelope> {
  const alg: PostQuantumEncryptedFieldAlgorithm =
    options.alg ?? 'X25519-ML-KEM-768-AES-256-GCM';
  const kem = getKemForAlgorithm(alg);
  const publicKeyBytes =
    typeof options.publicKey === 'string'
      ? decodeBase64Flexible(options.publicKey)
      : new Uint8Array(options.publicKey);

  if (publicKeyBytes.byteLength !== kem.lengths.publicKey) {
    throw new Error(
      `Invalid ${alg} public key length (expected ${kem.lengths.publicKey} bytes).`,
    );
  }

  const runtimeCrypto = getRuntimeCrypto();
  const encoder = new TextEncoder();
  const { cipherText, sharedSecret } = kem.encapsulate(publicKeyBytes);
  const encapsulatedKey = encodeBase64Url(cipherText);
  const salt = new Uint8Array(
    await runtimeCrypto.subtle.digest('SHA-256', cipherText.slice()),
  );
  const hkdfKey = await runtimeCrypto.subtle.importKey(
    'raw',
    sharedSecret.slice(),
    'HKDF',
    false,
    ['deriveBits'],
  );
  const derivedBits = await runtimeCrypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: encoder.encode(
        `vervet:pqc-encrypted-submission:v1:${alg}:${options.keyId}`,
      ),
    },
    hkdfKey,
    256,
  );
  const aesKey = await runtimeCrypto.subtle.importKey(
    'raw',
    derivedBits,
    {
      name: 'AES-GCM',
    },
    false,
    ['encrypt'],
  );
  const iv = new Uint8Array(12);
  runtimeCrypto.getRandomValues(iv);
  const additionalData = encoder.encode(
    `vervet:pqc-aad:v1:${alg}:${options.keyId}:${encapsulatedKey}:${options.aad ?? ''}`,
  );
  const ciphertext = await runtimeCrypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData,
    },
    aesKey,
    encoder.encode(value),
  );

  return {
    alg,
    keyId: options.keyId,
    encapsulatedKey,
    iv: encodeBase64Url(iv),
    ciphertext: encodeBase64Url(new Uint8Array(ciphertext)),
    ...(options.aad !== undefined ? { aad: options.aad } : {}),
  };
}

export function createPostQuantumEncryptedJsonField(
  value: unknown,
  options: PostQuantumEncryptedFieldOptions,
): Promise<EncryptedFieldEnvelope> {
  return createPostQuantumEncryptedField(JSON.stringify(value), options);
}

export function generatePostQuantumEncryptionKeyPair(
  alg: PostQuantumEncryptedFieldAlgorithm = 'X25519-ML-KEM-768-AES-256-GCM',
): GeneratedPostQuantumEncryptionKeyPair {
  const kem = getKemForAlgorithm(alg);
  const { publicKey, secretKey } = kem.keygen();

  return {
    alg,
    publicKey: encodeBase64Url(publicKey),
    secretKey: encodeBase64Url(secretKey),
    publicKeyBytes: publicKey,
    secretKeyBytes: secretKey,
  };
}

async function createEncryptedField(
  value: string,
  options: EncryptedFieldOptions,
): Promise<EncryptedFieldEnvelope> {
  const runtimeCrypto = getRuntimeCrypto();
  const iv = new Uint8Array(12);
  runtimeCrypto.getRandomValues(iv);
  const keyMaterial = await deriveEncryptedSubmissionKey(options);
  const cryptoKey = await runtimeCrypto.subtle.importKey(
    'raw',
    keyMaterial,
    {
      name: 'AES-GCM',
    },
    false,
    ['encrypt'],
  );
  const ciphertext = await runtimeCrypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
    },
    cryptoKey,
    new TextEncoder().encode(value),
  );

  return {
    alg: 'AES-256-GCM',
    keyId: options.keyId,
    iv: encodeBase64Url(iv),
    ciphertext: encodeBase64Url(new Uint8Array(ciphertext)),
    ...('encryptedDataKey' in options
      ? {
          encryptedDataKey: options.encryptedDataKey,
          ...(options.kmsEncryptionContext
            ? {
                kmsEncryptionContext: options.kmsEncryptionContext,
              }
            : {}),
        }
      : {}),
  };
}

async function deriveEncryptedSubmissionKey(options: EncryptedFieldOptions) {
  const runtimeCrypto = getRuntimeCrypto();
  const encoder = new TextEncoder();
  const keyMaterial =
    'plaintextDataKey' in options
      ? concatBytes(
          encoder.encode(`vervet:encrypted-submission:${options.keyId}:`),
          typeof options.plaintextDataKey === 'string'
            ? encoder.encode(options.plaintextDataKey)
            : options.plaintextDataKey,
        )
      : encoder.encode(
          `vervet:encrypted-submission:${options.keyId}:${options.masterSecret}`,
        );
  const digest = await runtimeCrypto.subtle.digest('SHA-256', keyMaterial);

  return new Uint8Array(digest);
}

function getKemForAlgorithm(alg: PostQuantumEncryptedFieldAlgorithm) {
  return alg === 'X25519-ML-KEM-768-AES-256-GCM'
    ? ml_kem768_x25519
    : ml_kem768;
}

function concatBytes(first: Uint8Array, second: Uint8Array) {
  const output = new Uint8Array(first.byteLength + second.byteLength);
  output.set(first, 0);
  output.set(second, first.byteLength);

  return output;
}

function getRuntimeCrypto() {
  const runtimeCrypto = globalThis.crypto;

  if (!runtimeCrypto?.subtle || !runtimeCrypto.getRandomValues) {
    throw new Error(
      'Web Crypto is required to create Vervet encrypted field envelopes.',
    );
  }

  return runtimeCrypto;
}

function encodeBase64Url(bytes: Uint8Array) {
  const alphabet =
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let output = '';

  for (let index = 0; index < bytes.length; index += 3) {
    const first = bytes[index] ?? 0;
    const second = bytes[index + 1] ?? 0;
    const third = bytes[index + 2] ?? 0;
    const triplet = (first << 16) | (second << 8) | third;

    output += alphabet[(triplet >> 18) & 63];
    output += alphabet[(triplet >> 12) & 63];
    output += index + 1 < bytes.length ? alphabet[(triplet >> 6) & 63] : '=';
    output += index + 2 < bytes.length ? alphabet[triplet & 63] : '=';
  }

  return output.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/u, '');
}

function decodeBase64Flexible(value: string): Uint8Array {
  const trimmed = value.trim();

  if (trimmed.length === 0 || !/^[A-Za-z0-9+/_-]+={0,2}$/u.test(trimmed)) {
    throw new Error('Value is not valid base64.');
  }

  const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized.padEnd(
    normalized.length + ((4 - (normalized.length % 4)) % 4),
    '=',
  );

  if (typeof globalThis.atob === 'function') {
    const binary = globalThis.atob(padded);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }

    return bytes;
  }

  return new Uint8Array(Buffer.from(padded, 'base64'));
}
