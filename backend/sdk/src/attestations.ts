import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from 'node:crypto';
import type {
  AttestationType,
  CreateAttestationBatchRequest,
  CreateAttestationRequest,
  IdentifierKind,
  SigningKeyAlgorithm,
  TokenStandard,
} from './types.js';

export interface CanonicalAttestationInput {
  partnerSlug: string;
  keyId: string;
  algorithm: SigningKeyAlgorithm;
  attestationType: AttestationType;
  sequenceNumber: number;
  recipientExternalId: string;
  recipientDisplayName: string;
  recipientIdentifier: string;
  identifierKind: IdentifierKind;
  chain: string;
  assetCode: string;
  assetSymbol: string;
  tokenStandard: TokenStandard;
  contractAddress: string;
  decimals: number | null;
  address: string;
  memo: string;
  issuedAt: string;
  effectiveFrom: string;
  expiresAt: string | null;
}

export type UnsignedAttestationRequest = Omit<
  CreateAttestationRequest,
  'algorithm' | 'signature'
> & {
  algorithm?: SigningKeyAlgorithm;
  recipientIdentifier: string;
  address: string;
};

export interface SignAttestationOptions {
  privateKeyPem: string | KeyObject;
}

export interface GeneratedAttestationSigningKey {
  algorithm: 'ED25519';
  createdAt: string;
  keyId: string;
  privateKeyPem: string;
  publicKeyFingerprint: string;
  publicKeyPem: string;
}

export interface GenerateAttestationSigningKeyOptions {
  createdAt?: Date;
  keyId?: string;
}

export interface AttestationValidationResult {
  canonicalPayload: string | null;
  errors: string[];
  normalizedPayload: CanonicalAttestationInput | null;
  payloadHash: string | null;
  signatureValid: boolean | null;
  valid: boolean;
  warnings: string[];
}

export interface ValidateAttestationOptions {
  now?: Date;
  publicKeyPem?: string | KeyObject;
  requireSignature?: boolean;
}

export interface AttestationBatchValidationResult {
  attestations: AttestationValidationResult[];
  errors: string[];
  valid: boolean;
}

export interface AttestationReplayHeaders {
  'X-Request-Nonce': string;
  'X-Request-Timestamp': string;
}

export interface AttestationSubmissionDryRun {
  body: CreateAttestationBatchRequest | CreateAttestationRequest;
  dryRun: true;
  method: 'POST';
  payloadHashes: string[];
  replayHeaders: AttestationReplayHeaders;
  url: string;
  validation: AttestationBatchValidationResult | AttestationValidationResult;
}

export interface CreateAttestationDryRunOptions extends ValidateAttestationOptions {
  baseUrl: string;
}

const chainAliases = new Map<string, string>([
  ['algo', 'algorand'],
  ['algorand mainnet', 'algorand'],
  ['algorand-mainnet', 'algorand'],
  ['arc', 'arc-testnet'],
  ['arc testnet', 'arc-testnet'],
  ['arc-testnet', 'arc-testnet'],
  ['arbitrum one', 'arbitrum'],
  ['arbitrum-one', 'arbitrum'],
  ['arb', 'arbitrum'],
  ['avalanche c-chain', 'avalanche'],
  ['avalanche-c-chain', 'avalanche'],
  ['avax', 'avalanche'],
  ['base mainnet', 'base'],
  ['base-mainnet', 'base'],
  ['base sepolia', 'base-sepolia'],
  ['base-sepolia', 'base-sepolia'],
  ['bitcoin mainnet', 'bitcoin'],
  ['bitcoin-mainnet', 'bitcoin'],
  ['btc', 'bitcoin'],
  ['bnb chain', 'bnb-smart-chain'],
  ['bnb smart chain', 'bnb-smart-chain'],
  ['bnb-smart-chain', 'bnb-smart-chain'],
  ['binance smart chain', 'bnb-smart-chain'],
  ['binance-smart-chain', 'bnb-smart-chain'],
  ['bsc', 'bnb-smart-chain'],
  ['bep20', 'bnb-smart-chain'],
  ['ethereum sepolia', 'ethereum-sepolia'],
  ['ethereum-sepolia', 'ethereum-sepolia'],
  ['hbar', 'hedera'],
  ['hedera hashgraph', 'hedera'],
  ['hedera mainnet', 'hedera'],
  ['hedera-mainnet', 'hedera'],
  ['op mainnet', 'optimism'],
  ['op-mainnet', 'optimism'],
  ['optimism mainnet', 'optimism'],
  ['optimism-mainnet', 'optimism'],
  ['polygon pos', 'polygon'],
  ['polygon-pos', 'polygon'],
  ['matic', 'polygon'],
  ['sui mainnet', 'sui'],
  ['sui-mainnet', 'sui'],
  ['the open network', 'ton'],
  ['ton mainnet', 'ton'],
  ['ton-mainnet', 'ton'],
  ['toncoin', 'ton'],
  ['tron mainnet', 'tron'],
  ['tron-mainnet', 'tron'],
  ['trc20', 'tron'],
  ['uni chain', 'unichain'],
  ['uni-chain', 'unichain'],
  ['world chain', 'world-chain'],
  ['world-chain', 'world-chain'],
]);

const evmChains = new Set([
  'ethereum',
  'base',
  'base-sepolia',
  'ethereum-sepolia',
  'arc-testnet',
  'arbitrum',
  'optimism',
  'polygon',
  'avalanche',
  'bnb-smart-chain',
  'unichain',
  'world-chain',
]);

export function createSignedAttestation(
  input: UnsignedAttestationRequest,
  options: SignAttestationOptions,
): CreateAttestationRequest {
  const attestation = {
    ...input,
    algorithm: input.algorithm ?? 'ED25519',
    signature: '',
  } satisfies CreateAttestationRequest;

  if (attestation.algorithm !== 'ED25519') {
    throw new Error('The SDK attestation signer currently supports ED25519.');
  }

  const canonicalPayload = serializeAttestationPayload(
    buildCanonicalAttestationInput(attestation),
  );

  return {
    ...attestation,
    signature: signAttestationPayload(canonicalPayload, options),
  };
}

export function generateEd25519SigningKeyPair(
  options: GenerateAttestationSigningKeyOptions = {},
): GeneratedAttestationSigningKey {
  const createdAt = options.createdAt ?? new Date();
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const privateKeyPem = privateKey
    .export({
      format: 'pem',
      type: 'pkcs8',
    })
    .toString();
  const publicKeyPem = publicKey
    .export({
      format: 'pem',
      type: 'spki',
    })
    .toString();

  return {
    algorithm: 'ED25519',
    createdAt: createdAt.toISOString(),
    keyId: options.keyId?.trim() || createDefaultKeyId(createdAt),
    privateKeyPem,
    publicKeyFingerprint: createPublicKeyFingerprint(publicKeyPem),
    publicKeyPem,
  };
}

export function buildCanonicalAttestationInput(
  input: Omit<CreateAttestationRequest, 'signature'> & {
    signature?: string;
  },
): CanonicalAttestationInput {
  const chain = normalizeChain(input.chain);

  return {
    partnerSlug: requireTrimmed(input.partnerSlug, 'partnerSlug').toLowerCase(),
    keyId: requireTrimmed(input.keyId, 'keyId'),
    algorithm: input.algorithm,
    attestationType: input.attestationType,
    sequenceNumber: input.sequenceNumber,
    recipientExternalId: requireTrimmed(
      input.recipientExternalId,
      'recipientExternalId',
    ),
    recipientDisplayName: input.recipientDisplayName?.trim() ?? '',
    recipientIdentifier: requireTrimmed(
      input.recipientIdentifier,
      'recipientIdentifier',
    ).toLowerCase(),
    identifierKind: input.identifierKind,
    chain,
    assetCode: requireTrimmed(input.assetCode, 'assetCode').toLowerCase(),
    assetSymbol: requireTrimmed(input.assetSymbol, 'assetSymbol').toUpperCase(),
    tokenStandard: input.tokenStandard,
    contractAddress: normalizeContractAddress(chain, input.contractAddress),
    decimals: input.decimals === undefined ? null : input.decimals,
    address: normalizeAddress(chain, requireTrimmed(input.address, 'address')),
    memo: input.memo?.trim() ?? '',
    issuedAt: new Date(input.issuedAt).toISOString(),
    effectiveFrom: new Date(input.effectiveFrom).toISOString(),
    expiresAt: input.expiresAt ? new Date(input.expiresAt).toISOString() : null,
  };
}

export function serializeAttestationPayload(
  payload: CanonicalAttestationInput,
): string {
  return JSON.stringify(payload);
}

export function hashAttestationPayload(payload: string): string {
  return createHash('sha256').update(payload).digest('hex');
}

export function signAttestationPayload(
  canonicalPayload: string,
  options: SignAttestationOptions,
): string {
  const privateKey =
    typeof options.privateKeyPem === 'string'
      ? createPrivateKey(options.privateKeyPem)
      : options.privateKeyPem;

  return sign(null, Buffer.from(canonicalPayload, 'utf8'), privateKey).toString(
    'base64',
  );
}

export function verifyAttestationSignature(
  canonicalPayload: string,
  signature: string,
  options: Pick<ValidateAttestationOptions, 'publicKeyPem'>,
): boolean {
  if (!options.publicKeyPem) {
    throw new Error('A public key is required to verify an attestation.');
  }

  const publicKey =
    typeof options.publicKeyPem === 'string'
      ? createPublicKey(options.publicKeyPem)
      : options.publicKeyPem;

  return verify(
    null,
    Buffer.from(canonicalPayload, 'utf8'),
    publicKey,
    Buffer.from(signature, 'base64'),
  );
}

export function validateAttestationRequest(
  input: unknown,
  options: ValidateAttestationOptions = {},
): AttestationValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  if (!isRecord(input)) {
    return {
      canonicalPayload: null,
      errors: ['Attestation must be a JSON object.'],
      normalizedPayload: null,
      payloadHash: null,
      signatureValid: null,
      valid: false,
      warnings,
    };
  }

  const attestation = input as Partial<CreateAttestationRequest>;

  validateEnum(
    errors,
    attestation.algorithm,
    'algorithm',
    signingKeyAlgorithms,
  );
  validateEnum(
    errors,
    attestation.attestationType,
    'attestationType',
    attestationTypes,
  );
  validateEnum(errors, attestation.identifierKind, 'identifierKind', [
    'PARTNER_HANDLE',
    'PARTNER_UID',
    'EMAIL_HASH',
    'PHONE_HASH',
    'BUSINESS_ID',
    'PAYMENT_HANDLE',
  ]);
  validateEnum(errors, attestation.tokenStandard, 'tokenStandard', [
    'NATIVE',
    'ERC20',
    'TRC20',
    'SPL',
    'OTHER',
  ]);

  if (
    !Number.isInteger(attestation.sequenceNumber) ||
    Number(attestation.sequenceNumber) < 1
  ) {
    errors.push('sequenceNumber must be a positive integer.');
  }

  if (!attestation.signature?.trim()) {
    const message = 'signature must not be empty.';

    if (options.requireSignature) {
      errors.push(message);
    } else {
      warnings.push(message);
    }
  }

  let normalizedPayload: CanonicalAttestationInput | null = null;
  let canonicalPayload: string | null = null;
  let payloadHash: string | null = null;

  try {
    normalizedPayload = buildCanonicalAttestationInput({
      ...(attestation as CreateAttestationRequest),
      algorithm: attestation.algorithm ?? 'ED25519',
      signature: '',
    });
    canonicalPayload = serializeAttestationPayload(normalizedPayload);
    payloadHash = hashAttestationPayload(canonicalPayload);
    validateTiming(errors, normalizedPayload, options.now ?? new Date());
  } catch (error: unknown) {
    errors.push(error instanceof Error ? error.message : String(error));
  }

  let signatureValid: boolean | null = null;

  if (
    canonicalPayload &&
    attestation.signature?.trim() &&
    options.publicKeyPem
  ) {
    try {
      signatureValid = verifyAttestationSignature(
        canonicalPayload,
        attestation.signature,
        {
          publicKeyPem: options.publicKeyPem,
        },
      );

      if (!signatureValid) {
        errors.push('Attestation signature verification failed.');
      }
    } catch (error: unknown) {
      errors.push(error instanceof Error ? error.message : String(error));
      signatureValid = false;
    }
  }

  return {
    canonicalPayload,
    errors,
    normalizedPayload,
    payloadHash,
    signatureValid,
    valid: errors.length === 0,
    warnings,
  };
}

export function validateAttestationBatchRequest(
  input: unknown,
  options: ValidateAttestationOptions = {},
): AttestationBatchValidationResult {
  if (!isRecord(input) || !Array.isArray(input.attestations)) {
    return {
      attestations: [],
      errors: ['Batch input must be an object with an attestations array.'],
      valid: false,
    };
  }

  const attestations = input.attestations.map((attestation) =>
    validateAttestationRequest(attestation, options),
  );
  const errors = attestations.flatMap((result, index) =>
    result.errors.map((error) => `attestations[${index}]: ${error}`),
  );

  return {
    attestations,
    errors,
    valid: errors.length === 0,
  };
}

export function createAttestationReplayHeaders(
  now = new Date(),
): AttestationReplayHeaders {
  return {
    'X-Request-Nonce': createRequestNonce(),
    'X-Request-Timestamp': now.toISOString(),
  };
}

export function createAttestationSubmissionDryRun(
  input: CreateAttestationBatchRequest | CreateAttestationRequest,
  options: CreateAttestationDryRunOptions,
): AttestationSubmissionDryRun {
  if (isBatchAttestationRequest(input)) {
    const validation = validateAttestationBatchRequest(input, {
      ...options,
      requireSignature: options.requireSignature ?? true,
    });
    const payloadHashes = validation.attestations.flatMap((result) =>
      result.payloadHash ? [result.payloadHash] : [],
    );

    return {
      body: input,
      dryRun: true,
      method: 'POST',
      payloadHashes,
      replayHeaders: createAttestationReplayHeaders(options.now),
      url: `${options.baseUrl.replace(/\/+$/u, '')}/v1/attestations/batch`,
      validation,
    };
  }

  const validation = validateAttestationRequest(input, {
    ...options,
    requireSignature: options.requireSignature ?? true,
  });

  return {
    body: input,
    dryRun: true,
    method: 'POST',
    payloadHashes: validation.payloadHash ? [validation.payloadHash] : [],
    replayHeaders: createAttestationReplayHeaders(options.now),
    url: `${options.baseUrl.replace(/\/+$/u, '')}/v1/attestations`,
    validation,
  };
}

function normalizeChain(value: string): string {
  const normalized = requireTrimmed(value, 'chain').toLowerCase();

  return chainAliases.get(normalized) ?? normalized;
}

function normalizeContractAddress(
  chain: string,
  contractAddress: string | undefined,
): string {
  if (!contractAddress?.trim()) {
    return '';
  }

  return normalizeAddress(chain, contractAddress);
}

function normalizeAddress(chain: string, address: string): string {
  if (evmChains.has(chain)) {
    if (!/^0x[a-fA-F0-9]{40}$/u.test(address)) {
      throw new Error('Invalid EVM address format.');
    }

    return address.toLowerCase();
  }

  if (chain === 'tron' && !/^T[1-9A-HJ-NP-Za-km-z]{33}$/u.test(address)) {
    throw new Error('Invalid Tron address format.');
  }

  if (chain === 'solana' && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/u.test(address)) {
    throw new Error('Invalid Solana address format.');
  }

  return address;
}

function requireTrimmed(value: string | undefined, fieldName: string): string {
  const trimmedValue = value?.trim() ?? '';

  if (!trimmedValue) {
    throw new Error(`${fieldName} must not be empty.`);
  }

  return trimmedValue;
}

const signingKeyAlgorithms = [
  'ED25519',
  'ES256K',
  'RSA_PSS_SHA256',
] satisfies SigningKeyAlgorithm[];

const attestationTypes = [
  'DESTINATION_ASSIGNMENT',
  'DESTINATION_ROTATION',
  'DESTINATION_REVOCATION',
  'IDENTIFIER_BINDING',
] satisfies AttestationType[];

function createDefaultKeyId(createdAt: Date): string {
  const timestamp = createdAt
    .toISOString()
    .replace(/[-:]/gu, '')
    .replace(/\..+$/u, 'Z');

  return `vervet-ed25519-${timestamp}-${randomBytes(4).toString('hex')}`;
}

function createPublicKeyFingerprint(publicKeyPem: string): string {
  return createHash('sha256').update(publicKeyPem).digest('hex');
}

function validateEnum<T extends string>(
  errors: string[],
  value: unknown,
  fieldName: string,
  allowedValues: readonly T[],
) {
  if (typeof value === 'string' && allowedValues.includes(value as T)) {
    return;
  }

  errors.push(`${fieldName} must be one of: ${allowedValues.join(', ')}.`);
}

function validateTiming(
  errors: string[],
  payload: CanonicalAttestationInput,
  now: Date,
) {
  const issuedAt = Date.parse(payload.issuedAt);
  const effectiveFrom = Date.parse(payload.effectiveFrom);
  const expiresAt = payload.expiresAt ? Date.parse(payload.expiresAt) : null;

  if (Number.isNaN(issuedAt)) {
    errors.push('issuedAt must be a valid ISO timestamp.');
  }

  if (Number.isNaN(effectiveFrom)) {
    errors.push('effectiveFrom must be a valid ISO timestamp.');
  }

  if (expiresAt !== null && Number.isNaN(expiresAt)) {
    errors.push('expiresAt must be a valid ISO timestamp.');
  }

  if (!Number.isNaN(issuedAt) && !Number.isNaN(effectiveFrom)) {
    if (issuedAt > effectiveFrom) {
      errors.push('effectiveFrom must be the same as or later than issuedAt.');
    }
  }

  if (
    expiresAt !== null &&
    !Number.isNaN(expiresAt) &&
    expiresAt <= now.getTime()
  ) {
    errors.push('expiresAt must be in the future.');
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isBatchAttestationRequest(
  value: CreateAttestationBatchRequest | CreateAttestationRequest,
): value is CreateAttestationBatchRequest {
  return 'attestations' in value && Array.isArray(value.attestations);
}

function createRequestNonce(): string {
  const runtimeCrypto = globalThis.crypto;

  if (runtimeCrypto?.randomUUID) {
    return runtimeCrypto.randomUUID();
  }

  if (runtimeCrypto?.getRandomValues) {
    const bytes = new Uint8Array(16);
    runtimeCrypto.getRandomValues(bytes);

    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join(
      '',
    );
  }

  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}
