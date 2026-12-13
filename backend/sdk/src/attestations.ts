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
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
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

export type SupportedSigningKeyAlgorithm =
  | 'ED25519'
  | 'ML_DSA_65'
  | 'ED25519_ML_DSA_65';

export interface SignAttestationOptions {
  algorithm?: SupportedSigningKeyAlgorithm;
  privateKeyPem: string | KeyObject;
}

export interface GeneratedAttestationSigningKey<
  TAlgorithm extends SupportedSigningKeyAlgorithm = SupportedSigningKeyAlgorithm,
> {
  algorithm: TAlgorithm;
  createdAt: string;
  keyId: string;
  privateKeyPem: string;
  publicKeyFingerprint: string;
  publicKeyPem: string;
}

export interface GenerateAttestationSigningKeyOptions {
  algorithm?: SupportedSigningKeyAlgorithm;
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
  algorithm?: SigningKeyAlgorithm;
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
  const inferredAlgorithm =
    input.algorithm ??
    options.algorithm ??
    inferAlgorithmFromPrivateKeyPem(options.privateKeyPem) ??
    'ED25519';
  const attestation = {
    ...input,
    algorithm: inferredAlgorithm,
    signature: '',
  } satisfies CreateAttestationRequest;

  if (!isSupportedSigningAlgorithm(attestation.algorithm)) {
    throw new Error(
      `Unsupported SDK attestation signing algorithm '${attestation.algorithm}'. Supported algorithms: ED25519, ML_DSA_65, ED25519_ML_DSA_65.`,
    );
  }

  const canonicalPayload = serializeAttestationPayload(
    buildCanonicalAttestationInput(attestation),
  );

  return {
    ...attestation,
    signature: signAttestationPayload(canonicalPayload, {
      ...options,
      algorithm: attestation.algorithm,
    }),
  };
}

export function generateEd25519SigningKeyPair(
  options: Omit<GenerateAttestationSigningKeyOptions, 'algorithm'> = {},
): GeneratedAttestationSigningKey<'ED25519'> {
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
    keyId: options.keyId?.trim() || createDefaultKeyId(createdAt, 'ED25519'),
    privateKeyPem,
    publicKeyFingerprint: createPublicKeyFingerprint(publicKeyPem),
    publicKeyPem,
  };
}

export function generateMlDsa65SigningKeyPair(
  options: Omit<GenerateAttestationSigningKeyOptions, 'algorithm'> = {},
): GeneratedAttestationSigningKey<'ML_DSA_65'> {
  const createdAt = options.createdAt ?? new Date();
  const { publicKey, secretKey } = ml_dsa65.keygen();
  const publicKeyPem = encodePem(ML_DSA_65_PUBLIC_PEM_LABEL, publicKey);
  const privateKeyPem = encodePem(ML_DSA_65_PRIVATE_PEM_LABEL, secretKey);

  return {
    algorithm: 'ML_DSA_65',
    createdAt: createdAt.toISOString(),
    keyId: options.keyId?.trim() || createDefaultKeyId(createdAt, 'ML_DSA_65'),
    privateKeyPem,
    publicKeyFingerprint: createPublicKeyFingerprint(publicKeyPem),
    publicKeyPem,
  };
}

export function generateHybridSigningKeyPair(
  options: Omit<GenerateAttestationSigningKeyOptions, 'algorithm'> = {},
): GeneratedAttestationSigningKey<'ED25519_ML_DSA_65'> {
  const createdAt = options.createdAt ?? new Date();
  const edPair = generateKeyPairSync('ed25519');
  const edPublicRaw = extractEd25519RawPublicKey(
    edPair.publicKey.export({ format: 'der', type: 'spki' }),
  );
  const edPrivateRaw = extractEd25519RawPrivateKey(
    edPair.privateKey.export({ format: 'der', type: 'pkcs8' }),
  );
  const mlDsaPair = ml_dsa65.keygen();
  const combinedPublic = Buffer.concat([edPublicRaw, mlDsaPair.publicKey]);
  const combinedPrivate = Buffer.concat([edPrivateRaw, mlDsaPair.secretKey]);
  const publicKeyPem = encodePem(HYBRID_PUBLIC_PEM_LABEL, combinedPublic);
  const privateKeyPem = encodePem(HYBRID_PRIVATE_PEM_LABEL, combinedPrivate);

  return {
    algorithm: 'ED25519_ML_DSA_65',
    createdAt: createdAt.toISOString(),
    keyId:
      options.keyId?.trim() ||
      createDefaultKeyId(createdAt, 'ED25519_ML_DSA_65'),
    privateKeyPem,
    publicKeyFingerprint: createPublicKeyFingerprint(publicKeyPem),
    publicKeyPem,
  };
}

export function generateSigningKeyPair(
  options: GenerateAttestationSigningKeyOptions = {},
): GeneratedAttestationSigningKey {
  const algorithm = options.algorithm ?? 'ED25519_ML_DSA_65';

  switch (algorithm) {
    case 'ED25519':
      return generateEd25519SigningKeyPair(options);
    case 'ML_DSA_65':
      return generateMlDsa65SigningKeyPair(options);
    case 'ED25519_ML_DSA_65':
      return generateHybridSigningKeyPair(options);
  }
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
  const algorithm =
    options.algorithm ??
    inferAlgorithmFromPrivateKeyPem(options.privateKeyPem) ??
    'ED25519';
  const payloadBytes = Buffer.from(canonicalPayload, 'utf8');

  if (algorithm === 'ML_DSA_65') {
    if (typeof options.privateKeyPem !== 'string') {
      throw new Error('ML_DSA_65 signing requires a PEM-encoded private key.');
    }

    const secretKey = decodePem(
      options.privateKeyPem,
      ML_DSA_65_PRIVATE_PEM_LABEL,
    );

    if (secretKey.byteLength !== ML_DSA_65_SECRET_KEY_BYTES) {
      throw new Error('Invalid ML-DSA-65 private key length.');
    }

    return Buffer.from(
      ml_dsa65.sign(payloadBytes, secretKey, {
        context: ML_DSA_65_CONTEXT,
      }),
    ).toString('base64');
  }

  if (algorithm === 'ED25519_ML_DSA_65') {
    if (typeof options.privateKeyPem !== 'string') {
      throw new Error(
        'ED25519_ML_DSA_65 signing requires a PEM-encoded private key.',
      );
    }

    const compositeSecret = decodePem(
      options.privateKeyPem,
      HYBRID_PRIVATE_PEM_LABEL,
    );

    if (compositeSecret.byteLength !== HYBRID_SECRET_KEY_BYTES) {
      throw new Error('Invalid ED25519_ML_DSA_65 private key length.');
    }

    const edPrivateRaw = compositeSecret.subarray(
      0,
      ED25519_RAW_PRIVATE_KEY_BYTES,
    );
    const mlDsaSecretKey = compositeSecret.subarray(
      ED25519_RAW_PRIVATE_KEY_BYTES,
    );
    const edPrivateKey = createPrivateKey({
      key: Buffer.concat([ED25519_PKCS8_PREFIX, edPrivateRaw]),
      format: 'der',
      type: 'pkcs8',
    });
    const edMessage = Buffer.concat([
      HYBRID_ED25519_DOMAIN_PREFIX,
      payloadBytes,
    ]);
    const edSignature = sign(null, edMessage, edPrivateKey);
    const mlDsaSignature = ml_dsa65.sign(payloadBytes, mlDsaSecretKey, {
      context: HYBRID_ML_DSA_CONTEXT,
    });

    return Buffer.concat([edSignature, mlDsaSignature]).toString('base64');
  }

  const privateKey =
    typeof options.privateKeyPem === 'string'
      ? createPrivateKey(options.privateKeyPem)
      : options.privateKeyPem;

  return sign(null, payloadBytes, privateKey).toString('base64');
}

export function verifyAttestationSignature(
  canonicalPayload: string,
  signature: string,
  options: Pick<ValidateAttestationOptions, 'algorithm' | 'publicKeyPem'>,
): boolean {
  if (!options.publicKeyPem) {
    throw new Error('A public key is required to verify an attestation.');
  }

  const algorithm =
    options.algorithm ??
    inferAlgorithmFromPublicKeyPem(options.publicKeyPem) ??
    'ED25519';
  const payloadBytes = Buffer.from(canonicalPayload, 'utf8');
  const signatureBytes = Buffer.from(signature, 'base64');

  if (algorithm === 'ML_DSA_65') {
    if (
      typeof options.publicKeyPem !== 'string' ||
      signatureBytes.byteLength !== ML_DSA_65_SIGNATURE_BYTES
    ) {
      return false;
    }

    try {
      const publicKey = decodePem(
        options.publicKeyPem,
        ML_DSA_65_PUBLIC_PEM_LABEL,
      );

      if (publicKey.byteLength !== ML_DSA_65_PUBLIC_KEY_BYTES) {
        return false;
      }

      return ml_dsa65.verify(signatureBytes, payloadBytes, publicKey, {
        context: ML_DSA_65_CONTEXT,
      });
    } catch {
      return false;
    }
  }

  if (algorithm === 'ED25519_ML_DSA_65') {
    if (
      typeof options.publicKeyPem !== 'string' ||
      signatureBytes.byteLength !== HYBRID_SIGNATURE_BYTES
    ) {
      return false;
    }

    try {
      const compositePublic = decodePem(
        options.publicKeyPem,
        HYBRID_PUBLIC_PEM_LABEL,
      );

      if (compositePublic.byteLength !== HYBRID_PUBLIC_KEY_BYTES) {
        return false;
      }

      const edPublicRaw = compositePublic.subarray(
        0,
        ED25519_RAW_PUBLIC_KEY_BYTES,
      );
      const mlDsaPublicKey = compositePublic.subarray(
        ED25519_RAW_PUBLIC_KEY_BYTES,
      );
      const edSignature = signatureBytes.subarray(0, ED25519_SIGNATURE_BYTES);
      const mlDsaSignature = signatureBytes.subarray(ED25519_SIGNATURE_BYTES);
      const edPublicKey = createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, edPublicRaw]),
        format: 'der',
        type: 'spki',
      });
      const edMessage = Buffer.concat([
        HYBRID_ED25519_DOMAIN_PREFIX,
        payloadBytes,
      ]);
      const edValid = verify(null, edMessage, edPublicKey, edSignature);
      const mlDsaValid = ml_dsa65.verify(
        mlDsaSignature,
        payloadBytes,
        mlDsaPublicKey,
        {
          context: HYBRID_ML_DSA_CONTEXT,
        },
      );

      return edValid && mlDsaValid;
    } catch {
      return false;
    }
  }

  if (algorithm !== 'ED25519') {
    return false;
  }

  try {
    const publicKey =
      typeof options.publicKeyPem === 'string'
        ? createPublicKey(options.publicKeyPem)
        : options.publicKeyPem;

    return verify(null, payloadBytes, publicKey, signatureBytes);
  } catch {
    return false;
  }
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
          algorithm: attestation.algorithm ?? options.algorithm,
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
  'ML_DSA_65',
  'ED25519_ML_DSA_65',
] satisfies SigningKeyAlgorithm[];

const ED25519_RAW_PUBLIC_KEY_BYTES = 32;
const ED25519_RAW_PRIVATE_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;
const ML_DSA_65_PUBLIC_KEY_BYTES = ml_dsa65.lengths.publicKey ?? 1952;
const ML_DSA_65_SECRET_KEY_BYTES = ml_dsa65.lengths.secretKey ?? 4032;
const ML_DSA_65_SIGNATURE_BYTES = ml_dsa65.lengths.signature ?? 3309;
const HYBRID_PUBLIC_KEY_BYTES =
  ED25519_RAW_PUBLIC_KEY_BYTES + ML_DSA_65_PUBLIC_KEY_BYTES;
const HYBRID_SECRET_KEY_BYTES =
  ED25519_RAW_PRIVATE_KEY_BYTES + ML_DSA_65_SECRET_KEY_BYTES;
const HYBRID_SIGNATURE_BYTES =
  ED25519_SIGNATURE_BYTES + ML_DSA_65_SIGNATURE_BYTES;

const ED25519_SPKI_PREFIX = Buffer.from(
  '302a300506032b6570032100',
  'hex',
);
const ED25519_PKCS8_PREFIX = Buffer.from(
  '302e020100300506032b657004220420',
  'hex',
);

const ML_DSA_65_PUBLIC_PEM_LABEL = 'ML-DSA-65 PUBLIC KEY';
const ML_DSA_65_PRIVATE_PEM_LABEL = 'ML-DSA-65 PRIVATE KEY';
const HYBRID_PUBLIC_PEM_LABEL = 'ED25519-ML-DSA-65 PUBLIC KEY';
const HYBRID_PRIVATE_PEM_LABEL = 'ED25519-ML-DSA-65 PRIVATE KEY';

const ML_DSA_65_CONTEXT = Buffer.from('vervet:attestation:ml-dsa-65:v1', 'utf8');
const HYBRID_ML_DSA_CONTEXT = Buffer.from(
  'vervet:attestation:ed25519-ml-dsa-65:v1',
  'utf8',
);
const HYBRID_ED25519_DOMAIN_PREFIX = Buffer.from(
  'vervet:attestation:ed25519-ml-dsa-65:v1:',
  'utf8',
);

const attestationTypes = [
  'DESTINATION_ASSIGNMENT',
  'DESTINATION_ROTATION',
  'DESTINATION_REVOCATION',
  'IDENTIFIER_BINDING',
] satisfies AttestationType[];

function isSupportedSigningAlgorithm(
  algorithm: string,
): algorithm is SupportedSigningKeyAlgorithm {
  return (
    algorithm === 'ED25519' ||
    algorithm === 'ML_DSA_65' ||
    algorithm === 'ED25519_ML_DSA_65'
  );
}

function inferAlgorithmFromPrivateKeyPem(
  privateKey: string | KeyObject,
): SupportedSigningKeyAlgorithm | null {
  if (typeof privateKey !== 'string') {
    return null;
  }

  if (privateKey.includes(`-----BEGIN ${HYBRID_PRIVATE_PEM_LABEL}-----`)) {
    return 'ED25519_ML_DSA_65';
  }

  if (privateKey.includes(`-----BEGIN ${ML_DSA_65_PRIVATE_PEM_LABEL}-----`)) {
    return 'ML_DSA_65';
  }

  return null;
}

function inferAlgorithmFromPublicKeyPem(
  publicKey: string | KeyObject,
): SupportedSigningKeyAlgorithm | null {
  if (typeof publicKey !== 'string') {
    return null;
  }

  if (publicKey.includes(`-----BEGIN ${HYBRID_PUBLIC_PEM_LABEL}-----`)) {
    return 'ED25519_ML_DSA_65';
  }

  if (publicKey.includes(`-----BEGIN ${ML_DSA_65_PUBLIC_PEM_LABEL}-----`)) {
    return 'ML_DSA_65';
  }

  return null;
}

function extractEd25519RawPublicKey(spkiDer: Buffer): Buffer {
  if (
    spkiDer.byteLength !==
      ED25519_SPKI_PREFIX.byteLength + ED25519_RAW_PUBLIC_KEY_BYTES ||
    !spkiDer
      .subarray(0, ED25519_SPKI_PREFIX.byteLength)
      .equals(ED25519_SPKI_PREFIX)
  ) {
    throw new Error('Unexpected Ed25519 SPKI DER structure.');
  }

  return spkiDer.subarray(ED25519_SPKI_PREFIX.byteLength);
}

function extractEd25519RawPrivateKey(pkcs8Der: Buffer): Buffer {
  if (
    pkcs8Der.byteLength !==
      ED25519_PKCS8_PREFIX.byteLength + ED25519_RAW_PRIVATE_KEY_BYTES ||
    !pkcs8Der
      .subarray(0, ED25519_PKCS8_PREFIX.byteLength)
      .equals(ED25519_PKCS8_PREFIX)
  ) {
    throw new Error('Unexpected Ed25519 PKCS8 DER structure.');
  }

  return pkcs8Der.subarray(ED25519_PKCS8_PREFIX.byteLength);
}

function encodePem(label: string, bytes: Uint8Array): string {
  const base64 = Buffer.from(bytes).toString('base64');
  const lines = base64.match(/.{1,64}/g) ?? [];

  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function decodePem(pem: string, expectedLabel: string): Buffer {
  const normalized = pem.trim().replace(/\r\n/g, '\n');
  const beginMarker = `-----BEGIN ${expectedLabel}-----`;
  const endMarker = `-----END ${expectedLabel}-----`;

  if (!normalized.startsWith(beginMarker) || !normalized.endsWith(endMarker)) {
    throw new Error(`Expected PEM block with label '${expectedLabel}'.`);
  }

  const body = normalized
    .slice(beginMarker.length, normalized.length - endMarker.length)
    .replace(/\s+/g, '');

  if (body.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/u.test(body)) {
    throw new Error(`Malformed base64 payload in '${expectedLabel}' PEM.`);
  }

  return Buffer.from(body, 'base64');
}

function createDefaultKeyId(
  createdAt: Date,
  algorithm: SupportedSigningKeyAlgorithm,
): string {
  const timestamp = createdAt
    .toISOString()
    .replace(/[-:]/gu, '')
    .replace(/\..+$/u, 'Z');
  const slug = algorithm.toLowerCase().replaceAll('_', '-');

  return `vervet-${slug}-${timestamp}-${randomBytes(4).toString('hex')}`;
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
