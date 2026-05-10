import type { EncryptedFieldEnvelope } from './types.js';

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
