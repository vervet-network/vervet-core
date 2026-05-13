import {
  createHash,
  createPrivateKey,
  sign,
  type KeyObject,
} from 'node:crypto';
import type {
  AttestationType,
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

export function buildCanonicalAttestationInput(
  input: Omit<CreateAttestationRequest, 'signature'>,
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
